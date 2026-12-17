# OpenWrt Docker ownership and publication mapping Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** Connect the production network binder and publication checker to Docker Engine observations. Identify bridge membership and exact published services for the installed container topology. Preserve the distinction between an approved bypass and a protected network.

**Architecture:** Fixed, local read-only Docker inventory. Cross-check active and dormant networks, gateways and container endpoints with kernel links and addresses. Reject uncertain ownership, conflicting bindings, unexpected namespace, bridge reuse or stale data. Derive Docker parts of the existing publication manifest separately from firewall and proxy owner attestations. No automatic exception, arbitrary API parameter, raw container data, shell or user data in reports. Preserve ordinary operation without Docker.

**Tech Stack:** Rust, OpenWrt, Docker Engine, Linux, LuCI.

### Task 1. Observe Docker networks on OpenWrt
- [x] TDD positive and adversarial cases for kernel ownership, dormant docker0, multiple bridges, TCP/UDP publications, stale and contradictory input.
- [x] Implement production observer. Integrate with policy binder and read-only site preview without treating visibility as a grant.
- [x] Run real Docker in ARM OpenWrt including a container on several networks. Verify membership changes invalidate previous approvals.
- [x] Separate QA and independent review before merge.
