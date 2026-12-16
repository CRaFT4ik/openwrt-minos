# Minos live OpenWrt controller Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** Replace the simulated service integration in our disposable ARM OpenWrt environment. The daemon launched by procd must actually hold the selected generation, own both Xray children and kernel state, report truthful status, and apply through the same LuCI RPC path. Use this implementation as a foundation for real commissioning.

**Architecture:** Keep default builds unavailable without a verified commissioning provider. Introduce a private controller factory over the one locked store and typed startup and runtime evidence. Shared integration code must not hardcode a board or project-specific LANs. Only a separate gated provider may describe the disconnected guest. Use real Guard, log, Adapter, topology watches, engine supervision and port evidence. No status synthesized just from toggles. No third-party service changes or production access. Unknown or unsupported features fail before mutation.

**Tech Stack:** Rust, OpenWrt procd, LuCI, Xray, nftables, isolated ARM64 guest and network namespaces.

## Global Constraints
- TDD on scoped commits. Independent QA and architecture review. Lab guest on internal TAP only. No external traffic or actual user or provider data. No activation of uncommissioned default builds. Keep all proof timeouts and guard semantics. No unconditional substitutes for custody or readiness on live systems.
- Isolated guest can assert precisely documented physical isolation and sole ownership. Require policy refusal for unsupported live features before changing a confirmed working system. Use a fixed test binary or explicit build feature with strong deployment isolation. Production integration will require additional evidence for actual board, services, health and upgrade retention. No privileged runtime switches from RPC.

### Task 1. Guarded live daemon

**Files:** minos-core/src/{transaction,service,rescue}*, minos-cli, lab, openwrt, docs/luci.md.

- [ ] Verify missing authority, cold order, real process ownership, dual-stack blocked fallback, proxy sockets, opt-out and rearm, service outage, rejection, crash/recovery and no false green state. No synthetic Review success, fake probe or broad trust in a release binary.
- [ ] Wire startup into procd on a real guest through the same private service and RPC. Preserve defaults. Preflight support in provider, verify product outputs under real controller at runtime, identify remaining limits. Exercise at least one browser-driven end-to-end change. Run targeted tests and independent review.
