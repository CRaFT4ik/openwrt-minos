# PassWall2 private migration proposal Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** Construct the installable Minos document from real on-device evidence and explicit administrator choices, without accepting runtime facts from LuCI. Reconfirm the exact source before handoff. No installation or writes on a physical router.

**Architecture:** One typed capture of UCI, generated main and extra profiles, kernel TCP ownership and ordered nftables bridge returns. Keep per-interface evidence private. Only offer a wider exception where it was proved and the administrator explicitly selected effective behavior. Preserve disabled ACLs, subscription credentials, rules, proxy addresses and scheduled updates. Make DNS selection explicit. Support verified local DoH behind dnsmasq, the original DoH and system resolver without optional tools. Fail closed if a selected source is unavailable. Require explicit health configuration for active remote routes. Preserve review warnings. Never expose a raw document or a reusable secret digest in the UI. No automatic application.

**Tech Stack:** Rust, LuCI, OpenWrt, Xray.

### Task 1. Build proposals from fresh private observations
- [x] Use actual packaged UCI and generated JSON plus synthetic 38-section import, altered paths, mismatched and partial evidence, empty defaults, disabled ACLs, swapped bridge names, and changed private records.
- [x] Keep source comparison and private candidate creation on the same validated inputs. Refuse duplicates, unsupported or unstable inputs. Preserve both original and selected DNS semantics and explicit consent for changed exposure.
- [x] Require re-read on confirmation and reject changed evidence even with matching counts. Keep raw UCI, credentials and generated content out of transport, logs and Debug.
- [x] Targeted QA, real ARM guest capture without applying, then independent architecture and quality review.

### Task 2. Integrate with LuCI
- [x] Add review, cancellation and scoped confirmation with visible differences, DNS choices and explicit acknowledgements. Use controller generation and freshness checks. Preparation has no application path. Timed rollback and commissioning are tracked separately in the trial plan.
- [x] Test expiry, conflicts, failed proposals, tab isolation, optional dependencies, permissions, browser usability and unchanged PassWall2 operation before handoff.
- [x] Independent QA and architecture review.
