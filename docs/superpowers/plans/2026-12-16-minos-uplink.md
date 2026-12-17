# OpenWrt production topology binding Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** Bind the normal OpenWrt interface layout to the same policy engine as the isolated network. Handle DHCP WAN, LAN bridge, physical or DSA ports, IPv6 and Docker without accepting unknown link roles.

**Architecture:** Produce a single checked role assignment from independent netifd and rtnetlink evidence, shared by the read-only site check and the ordinary runtime. Preserve continuous watch and generation invalidation. Retain all independent external approvals including Docker ownership, fw4 and offload. No implicit MAC, forwarding or bypass grants. Explicitly represent L2 conduit identity. DHCP lease change invalidates prior evidence. Do not equate any diagnostic with authorization.

**Tech Stack:** Rust, Linux, netifd, OpenWrt.

### Task 1. Bind production roles to live kernel links
- [x] Negative and positive tests for DSA user, conduit, bridge, peer/index mismatch, masquerading links and dynamics. No loss of old protections.
- [x] Implement production role binder, reuse for site and policy resolution. Explicit unsupported outcomes for incomplete observations.
- [x] Exercise realistic synthetic DSA fixtures and isolated OpenWrt network. Distinguish VM coverage from physical hardware.
- [x] QA and independent architecture review.
