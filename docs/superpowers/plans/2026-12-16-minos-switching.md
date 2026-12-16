# Minos runtime activation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse the established developer, QA and independent reviewer.

**Goal:** Bind the reviewed LuCI controller and Linux transaction machine to one locked Store. Exercise the actual dataplane through the same apply path in isolation, including the deliberate Kill Switch opt-out, mutation failure and status reconciliation.

**Architecture:** Keep one owner of the durable selector. Runtime code may borrow the exact read-only Store for a bounded phase but must never persist another independent selector. Keep all activation beneath independent rescue until durable confirmation. Apply opt-out only after confirmation and fresh proof. Distinguish runtime verification, stored configuration, and unresolved state.

**Tech Stack:** Rust stable musl, supervisor and transaction machine, nft, iproute2, real Linux namespaces, Xray, ARM64 OpenWrt.

## Global Constraints
- Resolve the intermittent dual-stack opt-out baseline (one run 0/10 both families, diagnostic replay 10/10) before accepting the dataplane. Count ingress and egress independently and preserve strict negative assertions.
- TDD, independent QA and architecture review per task, then whole branch review. Synthetic data only. No router operations, live endpoints, host routing, real secrets or host trust changes. All networking in isolated namespaces or disposable guests.
- No production enablement, test hooks or unsafe shortcuts. Keep production inactive until topology, barrier, health, DNS and crash recovery are independently qualified on the supported deployment. Never pretend that a lab Safety implementation proves real rescue.
- Durable confirmed_disarm is mandatory. During transition from armed to disarmed, including any document with Kill Switch off, always retain a guarded policy under rescue through durable confirmation. Preserve WAN SSH, unaffected traffic and ACL exceptions. No timing-based safety. Rollback must prove the old policy and runtime are restored. Fail closed on uncertain outcomes and require complete recovery before future changes.
- Keep one writer with no recursive acquisition or concurrent mutation. Bind staged and confirmed document identity, including private fields, journal, runtime generation and measured facts to the correct revision. No session or secret disclosure. A timeout alone cannot decide the outcome or authorize replay.

---

### Task 1. Single owner and durable activation gates

**Files:** minos-core/src/{service,store,transaction}.rs, minos-core/src/{service,transaction}/* and focused tests.

- [ ] Red tests for exact staged vs confirmed authority, evidence invalidation across rollback and commit, pre-commit disarm refusal, rejected activation, uncertain postcommit, crash boundaries and stale drafts. Preserve existing approval checks, private bytes guards and cold recovery.
- [ ] Refactor Machine to borrow the sole controller Store at each transition. Introduce a bounded activation contract with a pre-confirm preparation step and a post-confirm completion step, disarm only in the latter. Keep explicit rejection, verified result and uncertainty. Use typed lifetime-scoped evidence rather than duplicate Store copies. Commit.

### Task 2. Real machine behind the controller

**Files:** minos-core/src/{transaction,service}/*, minos-core/tests/*, lab/test_transaction.py and lab-only controller harness.

- [ ] Test reviewed changes through the private transport into real kernel rules, both IP families, engine launch, explicit opt-out, opt-in and service rejection including runtime outage. Use real positive and negative traffic controls, not just command exit codes.
- [ ] Implement the internal production-capable adapter with explicit safety, network observation, policy and readiness inputs. Bound long actions, avoid stale state reports, test resource cleanup, reconcile client timeout without replay. Exercise actual guest. Commit.

### Task 3. Recovery integration and evidence

**Files:** minos-core/src/{transaction,service}/*, lab/*, README.md, docs/luci.md.

- [ ] Interrupt at preparation, before and after confirmation, before release and during reconciliation. Verify prior and current selections against actual surviving effects. Require independent rescue until recovery, protect foreign resources, demonstrate status after reboot.
- [ ] Wire recovery and fresh facts to the guarded adapter. Document prerequisites remaining for deployment. Verify on ARM64 and request independent whole-branch review.
