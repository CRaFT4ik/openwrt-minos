# Active production route health Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** Keep selected Xray routes verified during long-lived production operation, including multiple nodes in the same profile. An idle subscription entry cannot disable working default routing.

**Architecture:** Reuse the Xray compiler's actual selected exits and per-node loopback proof. Separate the readiness lease from retry throttling. Bound workers, remaining proof lifetime and total batch time. Do not refresh stale evidence without a new authenticated result. Keep ordinary controller and isolated rehearsal on one code path. Guard traffic on uncertainty. Do not mark the VPN available on partial proof.

**Tech Stack:** Rust, Xray, Linux, HTTPS.

### Task 1. Refresh the full set of selected paths
- [x] Verify unknown, failed and expired health, skewed or missing paths, empty plans, a spare unreachable node and one unhealthy selected node among several.
- [x] Add bounded production renewal for both supervisors and preserve application-layer trust, controller quarantine, expiry, retry and dual-origin semantics.
- [x] Exercise real providers in a private network and targeted qualification/recovery tests.
- [x] Independent QA and architecture review.
