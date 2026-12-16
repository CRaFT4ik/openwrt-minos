# Minos transparent UDP destination isolation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Stop a first UDP destination selecting direct egress for later destinations on the same client socket.

**Architecture:** Xray 26.11.9 groups transparent UDP by source unless XRAY_CONE_DISABLED=true. Set it in the sanitized launch path. Independent tests must validate actual process behavior. Require explicit verification of engine capability for transparent UDP admission. Build-time version strings are insufficient. Bind proof to the exact executable opened, including across package replacement. Fail closed if capability is not verified. Local SOCKS UDP demultiplexing remains necessary.

**Tech Stack:** Rust, Xray, Linux namespaces.

**Spec:** [Design](../specs/2026-12-16-minos-design.md)

## Global Constraints

- Superpowers TDD and independent QA then review. Lab namespaces only. No live router access. No real credentials or process environment dumps.
- Keep environment cleared. Avoid inherited flags and accidental implicit environment overrides. Preserve existing config checks and private config transport. Never accept arbitrary executable proofs from LuCI.

## Review Focus

- Verify alternating direct / protected and direct / denied traffic on one source socket, both orders, same and different IPs, IPv4 and IPv6, visible at WAN with a positive control.
- Preserve blocked state on verification failure, avoid executing an unrelated binary during package replacement. Document what still requires privileged controller integration.

---

### Task 1. Engine policy and regression

**Files:** minos-core/src/xray/runtime.rs, lab/services.py, lab/test_transit.py, minos-core/tests/runtime.rs

- [x] Red tests demonstrating first-route reuse on Xray 26.11.9 with cone enabled. Reproduce both directions. Assert the real supervisor uses the same safe setting.
- [x] Configure sanitized launch for per-destination decisions. Ensure regressions actually exercise the process option. Recheck local mixed UDP and private config. Commit.

### Task 2. Capability admission

**Files:** minos-core/src/xray/{runtime,capability}.rs, minos-core/tests/runtime.rs, lab/test_xray_runtime.py

- [x] Require an operator-trusted digest for a behaviorally certified engine before accepting transparent UDP, use the same verified executable through launch. Test missing and mismatched digest, pathname swap, replacement at update and rollback. Ensure version strings alone confer no trust.
- [x] Check fresh installation, failure and recovery with a lab binary. Store no user-supplied digest in configuration. A later update controller will issue proof from isolated tests or a signed compatibility manifest. Keep proofs out of the web API. Ensure no path-based execution gap. Commit and request whole-branch review.
