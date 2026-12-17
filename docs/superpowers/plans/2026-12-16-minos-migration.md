# Minos PassWall2 migration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** Read real local PassWall2 UCI for migration and provide a safe LuCI inventory before transfer.

**Architecture:** Bounded fixed-source UCI reader preserves order, lists and anonymous sections. Reuse import validation. Keep inventory separate from independent runtime comparison and activation. No secret values returned to browser or logs.

**Tech Stack:** Rust, OpenWrt UCI, LuCI, rpcd.

### Task 1. Read installed configuration without changing it
- [x] Exercise realistic UCI with reordered fields, unsupported options, lists and duplicate keys, missing and malformed data.
- [x] Add read-only migration inventory to ordinary daemon and LuCI. Never substitute expected routing for running state.
- [x] Verify on isolated OpenWrt and in browser, include failure and permission cases.
- [x] Obtain independent QA and quality review before merge.
