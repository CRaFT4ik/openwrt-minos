# PassWall2 Xray routing comparison Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** Compare saved PassWall2 policy to the actual independent primary generated Xray configuration on OpenWrt. Reveal missing, unsupported or different rules before any transfer.

**Architecture:** Read fixed root-owned /tmp/etc/passwall2/acl/acl_default.json only in the existing bounded on-demand worker. Recheck sources. Use typed position-sensitive comparison with generated rule order, domain and IP expansion, BitTorrent, fallback, outbound protocol and peer identity. Do not equate tags with identity. Distinguish files from running process, listeners, firewall, DNS, geodata or actual egress. Never construct runtime evidence from expected policy. No transfer or switching.

**Tech Stack:** Rust, OpenWrt, LuCI. Reference upstream PassWall2 26.12.1-1 revision 73964c0cc6e7adddfa96a728515c5a7eb936dd0c.

### Task 1. Compare generated Xray routing and saved policy
- [x] Add independent positive fixtures and negative mutations. Order, missing pairs, bypass, unexpected selectors, spoofed target, fallback, malformed data, ambiguous destinations and wrong protocol all matter.
- [x] Implement bounded comparator and read-only report. No new permission, caller path, credentials or raw configuration in results.
- [x] Show comparison and limitations in LuCI. Targeted tests and ARM guest.
- [x] Independent QA then review and resolve blockers.
