# Minos real Xray peer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** Send real client payload through an isolated VLESS REALITY Vision peer using a node and policy configured in LuCI. Require real per-node HTTPS 204 responses before reporting success. Fail closed on loss of the peer, keep WAN SSH reachable.

**Architecture:** Extend the typed guarded ARM controller. Accept a commissioned, pinned lab CA and health target in this fixture only. Maintain fail-closed product defaults. Guard changes by confirmed selection and external authority. Avoid a special-case graph interpreter in production, reuse actual compiled policy and engine observation. No fabricated evidence and no untrusted shell.

**Tech Stack:** Rust, Xray, OpenWrt ARM, LuCI, separate WAN test namespace.

## Global Constraints
- TDD on scoped commits. Independent QA and architecture review. Isolated test data only, no production authority or contact. Route real payload via authorized peer. No general VPN or firewall claims based only on a successful probe.
- Fixture: peer endpoint 198.51.100.2:8443, TLS SNI lab.invalid. Independent TLS HTTPS probe service through peer, synthetic root pinned on guest. Use explicit review and application through the real catalogue and routing profile UI. Preserve previously covered features.

### Task 1. Real VLESS egress

**Files:** minos-core/src/{transaction,service,xray}, minos-cli, lab, docs/luci.md.

- [ ] Verify refusal for unsupported policy and loss of authority. Confirm actual peer data and distinct interface evidence from the ARM guest. Keep the system honest after lost health or process failure. Include both direct bypass and protected controls.
- [ ] Verify targeted tests, QA and independent review before integration. Distinguish isolated evidence from production readiness.
