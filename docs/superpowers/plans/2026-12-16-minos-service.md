# Minos LuCI and controller service Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse the established developer, QA and independent reviewer.

**Goal:** Connect real LuCI to a supervised controller through rpcd on isolated OpenWrt. Verify the three existing controls end to end, including a rejected change and unavailable service. No deployment until the full runtime, migration, packaging and final review have passed.

**Architecture:** Keep the exclusive Store and per-editor review state in a long-lived Rust service. A small rpcd executable plugin forwards only known typed calls over a private Unix socket. Use the existing LuCI overview and draft contract. Distinguish observed runtime, confirmed configuration, proposals and unavailable evidence.

**Tech Stack:** Rust, Linux, procd, rpcd, ubus, LuCI JS, Chromium, ARM64 OpenWrt VM.

## Global Constraints
- TDD, independent QA and architecture review for each task. Use Windows Git and isolated labs. No live access, host network changes, external services or real data. Only temporary guest snapshots for lifecycle tests.
- No arbitrary command, path, raw UCI, network destination, shell fragment or generic RPC forwarder. Typed narrow RPC, named read/edit/action ACLs. Never include secrets or session identifiers in logs, errors, traces, argv, persisted reviews, responses or browser storage. Avoid generic dump APIs.
- Disposable ARM64 guest preflight verified strict rpcd ACL, a String parameter carrying inner JSON preserving explicit false and u64 string precision, and automatic editor metadata with the real LuCI library. Keep method identity outside the payload, scope an ephemeral editor key using a non-reversible internal binding, reject missing credentials for writes, and never trust caller-provided identity. Keep opaque configuration and all secrets out of the public status object. No raw submissions in process arguments.
- The controller owns writes and rollback. Changes must go through review then explicit confirmation and a real apply boundary. The release build must refuse activation without a working runtime. A deterministic test backend is allowed only in lab binaries. Never simulate protection or report success for pending, unverified or failed changes.
- Limit memory, connections, request and reply sizes, polling, review lifetime and outstanding edits. Deadlines must cover slow I/O, subprocesses and busy services. Preserve scheduled and running work. No manual CLI or firewall steps in the UI. Retain the three independent controls, including explicit confirmation to disarm.

---

### Task 1. Typed controller and private transport

**Files:** minos-core/src/{lib,service,draft}.rs, minos-core/src/service/*, minos-core/tests/service.rs and related lab fixtures.

- [x] Red tests against a real Store and private Unix socket. Verify endpoint identity, stale and parallel edits, revision precision, one-use scoped approvals, expiry across suspend and restart, interrupted client, unknown or duplicated fields, oversized and stalled input, shutdown, no raw state exposure and disarm confirmation.
- [x] Implement the minimal controller interface for status, review, cancel and submit. Use a single bounded writer, a typed runtime adapter accepting or rejecting a candidate, and precise classified errors. Never hold a Store mutation open waiting on client I/O. Require fresh evidence to display an observed route. Explicitly handle pending and uncertain durable state. Match overview.create({canEdit,review,prepare,cancel}) and update({revision,policy,runtime}); preserve decimal string revisions, fail closed for absent runtime facts. Cancel cannot mutate active policy and should not cancel a newer edit in another tab. Test and commit.

### Task 2. OpenWrt service and rpcd integration

**Files:** minos-cli/src/*, minos-cli/Cargo.toml, minos-core/src/service/*, openwrt/*, lab/*, Cargo.lock if needed.

- [x] Red tests for exact rpcd list/call behavior, typed restricted envelope, method ACLs, editor binding, service start/stop, restart after failure, refused unsupported actions and redacted errors. Exercise actual rpcd, ubus and procd in virtual OpenWrt.
- [x] Wire service entrypoint, rpcd adapter and least-privilege ACLs. Keep service inactive on installation until explicit commissioning and provide truthful unavailable status. Admit lab runtime only through a separate non-packaged test executable. Commit.

### Task 3. Real LuCI page and browser flow

**Files:** luci-app-minos/*, lab/ui/*, docs/luci.md and README.md.

- [x] Red tests for menu discovery, loading, read-only rendering, polling, error and reconnect, conflicting browser edits, review, consent, confirmation and runtime reconciliation. Test mobile and desktop. Include a live ARM64 virtual LuCI exercise through the real rpcd adapter.
- [x] Add thin view and RPC bindings, show administrator guidance at the relevant point, avoid manual firewall instructions and unsafe retries. Document support boundaries. Test, commit and request whole-branch review.
