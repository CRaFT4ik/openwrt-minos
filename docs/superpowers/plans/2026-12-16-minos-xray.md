# Minos Xray data plane Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Compile validated Minos policies into private Xray configurations. Exercise real proxy and transparent flows with synthetic credentials.

**Architecture:** Compile per-inbound routing policy into ordered branches. Use generated internal names with unambiguous reference mapping. Xray owns classification. Linux retains the independent transit barrier. Build only on checked network inventory and concrete endpoint resolution. A failed gate leaves the caller's prior generation intact.

**Tech Stack:** Rust, Xray 26.11.9, isolated Linux network namespaces, synthetic origins and local test nodes.

**Spec:** [Design](../specs/2026-12-16-minos-design.md)

## Global Constraints

- No live changes. Do not fetch production subscriptions or use actual credentials. Fixtures must be synthetic. Never include secret-bearing generated artifacts in Git or diagnostics.
- Development with failing tests, independent behavior tests, independent architecture and quality review, fixes and recheck before next block.
- Preserve all three independent flags and explicit firewall4 authority over listener access.
- Do not silently drop unsupported options or fall back to freedom. DNS isolation, GeoView, persistent boot protection, live inventory and service integration have separate gates before release.

## Review Focus

- Verify through payloads, outbound identity and negative controls. Confirm the first outbound is fail closed.
- Raw Xray diagnostics may contain sensitive addresses. Expose bounded reason codes only. No shell eval.
- Test cold start, missing runtime facts and changed files. No port ownership inferred only from connect success.

---

### Task 1. Private transport compilation

**Files:** minos-core/src/xray/{mod,outbound,private}.rs, minos-core/src/lib.rs, minos-core/tests/xray.rs and lab fixtures.

- [ ] Start with failed tests for VLESS REALITY Vision, SOCKS auth, direct, block, randomized and manual fingerprint override, IPv6 endpoint, fragment tlshello and rejection on missing bootstrap or invalid marks.
- [ ] Create private, non-Debug configuration sink. Emit pinned server IP keeping SNI. Use generated distinct outbound tags, mark all outbound paths including specially handled fragment dialers. Use runtime endpoint input for real domain lookups. Preserve explicit insecure settings only with recorded acceptance.
- [ ] Feed private config to actual Xray -test on stdin without writing or printing secrets. Verify via synthetic node round trip and rejection on mismatched credentials. Check no physical network traffic. Verify log controls.
- [ ] Run fmt, clippy and tests. Commit.

### Task 2. Ordered shunts and inbound selection

**Files:** minos-core/src/xray/{inbound,routing,mod}.rs, minos-core/tests/xray.rs, lab/test_xray_policy.py and local helpers.

- [ ] Failing tests for overlapping shunt destinations, disabled binding, separate IP and domain branches, protocol and network filters, default delegation, explicit denial, private rules, absent tags and chained profiles.
- [ ] Resolve profiles into bounded routing programs. Preserve order, source, selector, strategy, exclusions and matching semantics. Resolve each branch fully or fail validation. Bind authorized internal transparent sockets for selected profile/ACL via explicit inputs. Separate client and router traffic. Keep direct exceptions and WAN replies outside Xray.
- [ ] Support mixed TCP and optional UDP and separate HTTP with the same credential semantics. Test mixed and HTTP-only ports on real Xray. Confirm authenticated and rejected flows via positive and negative origins. Exercise the active import profile with synthetic geo assets, comparing selected egress.
- [ ] Run fmt, clippy and tests. Commit.

### Task 3. Health and process handover

**Files:** minos-core/src/xray/{runtime,probe,mod}.rs, minos-core/tests/runtime.rs, lab/test_xray_runtime.py.

- [ ] Fail tests on occupied sockets, dead or unready process, live process with failing outbound, timeout, invalid candidate, stale probes and unsynchronized time. Exercise separately blocked and direct routes.
- [ ] Add guarded private Xray preflight and supervised lifecycle adapter with bounded IO, strict timeout, owned PID handles and cleanup. Keep unrelated processes intact. Expose readiness facts to the external transaction controller. Never enable production routing from this adapter.
- [ ] Verify traffic health for selected outbounds, backoff, monotonic deadlines, per-node failure and lossless policy rollback with synthetic endpoints. Test Kill Switch enabled and disabled selection, preserve explicit block decisions for live classification, document engine absence separately.
- [ ] Run native and cross-arch checks, whole-branch review and retain pending integration gates before merging.
