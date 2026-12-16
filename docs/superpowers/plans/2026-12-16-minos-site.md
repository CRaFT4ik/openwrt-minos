# Minos OpenWrt site integration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** Replace the lab-only view of the network with a production read-only OpenWrt preflight. Expose facts through LuCI before changing the router. Bind LAN, WAN, Docker and policy exclusions to the running network. Distinguish an unavailable observation from an unsupported configuration. Do not issue fake readiness.

**Architecture:** Reuse the topology collector and policy validators. Cross-check actual netifd interface status through ubus with observed links, addresses and masters. Include interface mapping, Docker selectors and existing offload conflicts. Filter outputs to a fixed bounded typed report. Keep this available on the ordinary daemon even when activation is disabled. Read-only results cannot grant activation. No service modifications or user data in logs.

**Tech Stack:** Rust, OpenWrt ubus, LuCI, procd, Linux rtnetlink.

## Global Constraints
- TDD on scoped commits. Independent QA and architecture review. Isolated fixture only. No router operations. No changes to routing. No execution of caller-provided commands. No raw ubus data, credentials, addresses, MACs or user names exposed. Unknowns block commissioning.
- Reuse evidence from this preflight in later commissioning. Keep IO bounded and avoid blocking watchdog or activation.

### Task 1. Observe the actual OpenWrt network
- [ ] Verify missing, inconsistent, reordered and stale network observations with focused tests. Cover DSA, dynamic WAN, Docker and bridge semantics without weakening the existing safety checks.
- [ ] Implement production observer, bounded read RPC, ACL and dashboard including actionable blockers.
- [ ] Exercise targeted Rust tests and browser and ARM guest. Check permissions and disclosure.
- [ ] Obtain independent QA and architecture and quality review before merge.
