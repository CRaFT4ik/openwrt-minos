# PassWall2 bridge exceptions Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** Compare enabled PassWall2 interface exceptions against live nftables on the disposable ARM guest. In particular distinguish an unconditional TCP and UDP bypass from a return on DNS alone.

**Architecture:** Read only fixed inet passwall2 tables via bounded local nft. Prove the applicable family, protocol, ingress selector, verdict, and rule order from the installed release. Do not equate tags, comments or disabled ACLs with enforcement. Keep any difference from UCI explicit. Never infer permission to bypass from an unavailable or ambiguous snapshot. Show only non-sensitive aggregates in LuCI. No grant or change to traffic.

**Tech Stack:** Rust, nftables, OpenWrt, LuCI.

### Task 1. Compare effective bridge returns
- [ ] Verify a real packaged PassWall2 installation under ARM emulation and derive minimal reproducible fixtures.
- [ ] Test missing, partial and conflicting selectors and ordering. Add the bounded collector and compare with the structured import.
- [ ] Show the result in LuCI, test stale and contradictory responses and real guest checks.
- [ ] Independent QA and architecture review before integration.
