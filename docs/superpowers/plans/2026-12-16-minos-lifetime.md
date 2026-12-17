# Production Xray lifetime Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** Prevent unmanaged Xray listeners surviving controller death in ordinary Linux builds. Keep the same semantics in the ARM rehearsal and release.

**Architecture:** Set the Linux parent death signal at the common engine command builder. Verify the parent again after arming. Fail closed on unsupported exec types that could clear the signal. Preserve separate qualification, health and guard requirements. No user-controlled opt-out.

**Tech Stack:** Rust, Linux, Xray.

### Task 1. Couple Xray lifetime to the owning controller
- [ ] Reproduce surviving listeners or child at parent death without isolated features. Ensure child runs normally while controller is alive.
- [ ] Eliminate the feature-specific lifetime switch and validate executable metadata.
- [ ] Confirm real Xray listener closes under abrupt supervisor death in a disposable network.
- [ ] Independent QA and architecture review.
