# Minos direct proxy continuity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** An explicit direct listener, especially HTTP CONNECT for DDNS, stays available during remote peer outages including recovery and retry waits. Verify the direct path while the peer is unreachable, not just before and after. Keep protected clients blocked and WAN SSH independent.

**Architecture:** Separate direct-only service ownership from peer health. Only an explicit direct route, exact previously approved listener and verified owner may operate independently. Preserve ordinary listener policy, source, bind, dual-stack, authentication, UDP and DNS checks. Avoid opening a broad direct fallback or bypass. Ensure no partial rollback, endpoint conflict, dangling worker or stale permission. Reuse Xray engines and sealed configs, avoid an extra process if actual invariants hold. Never weaken guard or let a stale worker retain authority. Keep all activation, stop and cold-start boundaries intact.

**Tech Stack:** Rust, Xray, Linux, ARM OpenWrt, LuCI.

## Global Constraints
- TDD on scoped commits. Independent QA and architecture review. Isolated fixture only. No router operations. No unverified activation or external access. Fail closed if policy, identity or time evidence is lost. No credentials in diagnostics.
- The peer failure scenario must preserve explicit DDNS access while denying protected routes. Uncertain local engine loss and tampered policy remain guarded. Explicit policy edits must retire old listeners. Maintain previous retry policy and canonical kernel evidence.

### Task 1. Independent direct listeners
- [ ] Reproduce loss of previously granted explicit direct service during a remote outage and cover cancellation, stale evidence and ownership tests.
- [ ] Implement direct service continuity across confirmed remote peer loss without weakening protected proxy behavior. Cover retry, exhaustion, authority loss and cleanup.
- [ ] Validate uninterrupted direct payload and protected route denial on real synthetic peer outage and after return. Verify no routing leak and unchanged firewall authority.
- [ ] Obtain independent QA and architecture and quality review before merge.
