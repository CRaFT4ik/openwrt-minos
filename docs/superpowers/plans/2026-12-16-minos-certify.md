# Minos automatic Xray compatibility check Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Automatically qualify signed candidate engines without touching live traffic or relying on a version string. Keep the prior verified engine on failed upgrades.

**Architecture:** A dedicated short-lived worker thread creates an anonymous network namespace with only loopback, rechecks separation, and uses deterministic disposable TPROXY rules to send positively identified messages to two different sinks. Prove first-destination decisions do not carry over. Bind success to the exact candidate executable, not an arbitrary supplied digest. Signature checking and update promotion remain controller responsibilities.

**Tech Stack:** Rust, Linux, nftables, Xray, OpenWrt.

**Spec:** [Design](../specs/2026-12-16-minos-design.md)

## Global Constraints

- Superpowers TDD with independent QA then review. No live router access. Lab commands inside an outer unshare -n only. No global firewall, host namespace mutation or published endpoints. Never use named persistent namespaces.
- Only a pretrusted binary can be tested. Verify this feature separately from signature checks, never execute a download as its own signature verification. No shell, untrusted args, inherited credentials or real configurations.
- A failed check is a closed gate. Do not silently downgrade. An existing accepted engine may remain in service. No live routes or active configuration changes here.

## Review Focus

- Ensure read-back of worker netns separation before any mutation, including in multithreaded controllers. Leave zero rules or child processes outside the worker. Validate no network exposure and no command injection. Check time limits and process death cleanup.
- Sender sockets must be reused for alternating same-IP different-port and different-IP same-port targets. Confirm both destinations with distinct positive receipts in both orders. Exercise IPv4 and IPv6. No success inferred from loss.

---

### Task 1. Isolated sandbox

**Files:** minos-core/src/xray/{mod,sandbox}.rs, lab/test_engine_sandbox.py

- [x] Red tests demonstrating failure without privilege, bounded tool execution, child failures, parallel parent traffic and unchanged nft/ip/netns inventories on both success and failure.
- [x] Implement Linux worker-only network namespace and bounded sanitized fixed tool invocations. Verify only loopback and kernel capability before installing the temporary rules. Commit.

### Task 2. Destination proof

**Files:** minos-core/src/xray/{runtime,capability,sandbox}.rs, lab/test_engine_sandbox.py, minos-core/tests/runtime.rs

- [x] Red tests showing the lab unsafe variant fails and the actual production launch settings pass. Exercise replacement of the pinned path, early exit and unavailable features. Check repeated attempts, stale results and cleanup.
- [x] Send unguessable challenges through transparent UDP and positively verify the exact target at both sinks. Bind success to the verified opened candidate. Use a single bounded deadline. No traffic through real interfaces. Verify locally and request whole-branch review.
