# Minos independent startup guard Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse the established developer, QA and independent reviewer.

**Goal:** Replace the disposable guest's blanket forward drop fixture with an independently owned, verified dual-stack barrier. Start it before netifd. Keep direct WAN SSH and local router management available without Xray. Verify separately from the controller and integrate fenced switching only in the lab.

**Architecture:** Separate small offline startup program with a minimal trusted input and no DNS, Xray, LuCI, service socket or provider prerequisites. Two independent kernel mechanisms for protected forwarding across nft flush or netifd rule loss. Use RPDB fallback and a separate nft table with no dependency on Minos generation numbers. No new permissive routes or wall-clock expiry. Hold uplink startup until guards verified. A crash or uncertain release retains protection. The trusted administrator simultaneously removing all barriers, a foreign unverified firmware, or factory reset cannot be covered. No automatic release on status, timeout or PID.

**Tech Stack:** Rust, Linux, nftables, iproute2, OpenWrt procd and netifd. Synthetic namespaces and real disposable ARM64 OpenWrt guests.

## Global Constraints
- TDD, independent QA then spec/architecture and quality review per task and whole branch. No router operations, production enablement, host routes, credentials, actual external endpoints or edits to other packages. All kernel operations in unshared network namespaces or throwaway guests only. No configuration edits outside test images. No new mandatory manual steps. Administrative workflow remains LuCI.
- Preserve IPv4 and IPv6 access to the router and direct replies including established and fresh WAN SSH. No unsafe conntrack shortcut. No auto-trust of new links, recycled names, forged marks, stale receipts, offload or conflicting resources. Preserve verified exceptions and internal connectivity as policy permits, and distinguish boot preflight before source identity is available from steady-state Xray loss. Never route clients through explicit proxy ports. Never activate on unsupported policy.
- Test original packets with independent LAN/WAN capture, controls before/after, reject drops, late packets, unknown state. Both IP families and direct TCP SYN, UDP including QUIC, DNS. No timing-based safety. Distinguish full external rescue, steady-state Kill Switch and deliberate opt-out. Early guard remains independent of controller replacement. No removal of unowned resources or modifications to fw4/netifd source.
- Startup guard is conservative during installation, recovery and boot before full policy has been verified. Release only against the exact currently selected generation and independently proven, live replacement barriers. No claims of production readiness while custody, health, DNS, uplink gating, unsupported hardware or persistence remain unverified.

---

### Task 1. Independent dual-stack kernel barrier

**Files:** minos-core/src/rescue*, minos-core/src/lib.rs, focused tests and lab/test_rescue.py, minimal shared observation changes if necessary.

- [x] Red tests exercising actual forwarding and return paths, standalone nft loss and routing rule loss separately, established flows, duplicate/foreign state, partial installation, ownership and replay after writer death. Use independent controls, no user network. Establish the exact supported baseline and distinguish unready boot from protected steady state.
- [x] Implement small deterministic install and observe primitives. Minimal fallback with no implicit WAN trust, safe repeat under writer lock, exact preflight and readback, verify routing precedence and interface assumptions. No production release path yet. Commit.

### Task 2. OpenWrt startup and uplink ordering

**Files:** minos-cli/src/bin/*, minos-core/src/rescue*, openwrt/*, lab/* and documentation.

- [x] Test actual cold boot, stopped controller, absent Xray, limited storage, boot gate failure, netifd and fw4 reload/restart, isolated loss of either barrier and maintenance including upgrade/disable. Continuous independent WAN and SSH probes. Explicitly establish what happens if an early executable or hook is absent.
- [x] Implement separate minimal disabled-by-default early service and guarded uplink sequencing with verified commissioning requirements. No startup depending on LuCI, DNS or Xray. Prove SSH works with WAN up before Xray. Fail safely on unsupported topology. Commit.

### Task 3. Verified handoff to switching

**Files:** minos-core/src/{transaction,rescue,service}*, lab/*, README.md, docs/luci.md and OpenWrt packaging notes.

- [x] Prove the recovery and application paths under actual independent guards with non-overlapping ownership, both directions of the Kill Switch toggle, controller loss and stale evidence. Test release refusal for a partial handoff. Preserve explicit exemptions including Docker and published responses where verified and ensure Xray loss cannot affect SSH.
- [x] Bind barrier to the transaction writer and exact replacement evidence. Exercise in disposable guests. Document activation prerequisites and exclusions. Keep production inactive until subsequent integration and final approval. Run regression suite and independent whole-branch review.
