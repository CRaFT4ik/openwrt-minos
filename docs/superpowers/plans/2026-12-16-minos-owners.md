# PassWall2 live listener comparison Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** Identify whether enabled PassWall2 listeners on the current system actually belong to Xray processes started for the primary and secondary profiles.

**Architecture:** Reuse the bounded Linux socket collector, verify socket and exclusive PID ownership, executable identity and selected config argument in our network namespace. Recheck observations. Only aggregate status and counts leave the service. No live traffic to private endpoints, changes, deployment or granting migration permissions. Distinguish wildcard IPv6, loopback and exact address evidence. Socket ownership cannot prove routing or protocol.

**Tech Stack:** Rust, procfs, OpenWrt, LuCI.

### Task 1. Bind expected listener ports to observed Xray processes
- [x] Targeted tests for absent, duplicate, borrowed, stale and wrong bindings and arguments, mixed UDP and HTTP cases.
- [x] Implement bounded socket observation and read-only inventory integration. Use fixed profile paths only.
- [x] Exercise real Xray on isolated guest and LuCI.
- [x] QA and independent architecture review before merge.
