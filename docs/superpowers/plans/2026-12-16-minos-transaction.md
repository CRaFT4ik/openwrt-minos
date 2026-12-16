# Minos protected network transactions Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Apply and recover a validated, pinned network generation through fixed Linux adapters under an exclusive lock, preserving external access and protective barriers.

**Architecture:** Keep network transition orchestration separate from reader proofs and service readiness. Authorize commands through fresh validated state, scope, private journal and evidence. Deny operations in any other namespace. Do not treat successful tool exit as completed readback. Protect every partial state and uncertain commit.

**Tech Stack:** Rust, Linux namespaces, OpenWrt ARM, nft, rtnetlink for writes, ip-full for independent testing, procd.

**Spec:** [Design](../specs/2026-12-16-minos-design.md)

## Global Constraints

- Superpowers TDD with independent QA and review. Work only on synthetic data inside dedicated test namespaces or disconnected OpenWrt guests. No access to live router or host network changes. Root only in an outer unshare -n test lab. No generic command runner available to user input. No exposing raw rules or configuration in logs. No foreign changes. No shell for network transactions.
- Require fresh, trusted evidence, protect the active and candidate masks until old state retires, and never declare a generation active before verifications. Keep active/pending records across process failure on this boot. Never trust a journal from a past boot. Bound input, memory, process lifetime, output, and retries. Require durable order with parent sync, locked ownership and crash recovery. Whole-branch independent review firewall 17fabbe minor receipt.rs:14-19. When implementing production Controller document and reject all nonempty stderr for nft check, commit, list, as observe.rs. No success on truncation or diagnostic. An uncertain commit requires reconciliation under protection. Test delayed stderr and commit uncertainty.
- Child processes issuing nft writes must not outlive exclusive ownership. A killed parent must not release the writer lock while a surviving nft can still commit. Guard parent death races during spawn, ensure lock continuity via a dedicated inherited flock descriptor only to that trusted helper, or equivalent proven approach. No descriptor inheritance into unrelated commands. Test abrupt controller death and late transactions. Define fixed lock and journal locations under root-only runtime storage with safe boot and namespace checks, using a distinct durable allocator for group ranges.
- Production plans are compiled only from Evidence::prepare. Receipt::check_pinned verifies the sealed plan under the original subscription including exact RPDB and undo vectors, previous guard and dry run. Verify actual ownership of each side effect separately under the journal. Use install_pinned, reopen_pinned and observe_pinned for activation. Do not treat Receipt::bytes as an active proof. An interrupted subscription can only authorize retirement through the separate wire proof and independent barriers. In-flight changes to foreign rules and lifetime are not made atomic by polling.
- No production ip command execution. With iproute2 group, rt_tables and rt_protos aliases even numeric arguments can select wrong kernel IDs. Use raw typed rtnetlink requests binding interface index and exact selectors, validated ACK sequence and sender, NLM_F_CREATE|NLM_F_EXCL for additions, unknown-result reconciliation and authoritative re-observation. Keep plan argv solely as a sealed projection of typed entries, never general parsing. Preserve command mutation rejection. Use fixed nft with actual alias guards and group proofs.
- Persist allocated link group high-water mark before assignment. Durably burn unused numbers on failure and restart. Mixed outcomes require positive verification and exact cleanup under a separate barrier. Never choose a group found on a device for fresh admission. On active recovery after watch loss retire the old generation first, retain the guard, use a fresh observed assignment for current links and leave foreign group owners unchanged. Preserve bound WAN SSH and native loopback. Verify disabling uses previous protected state and explicit persisted opt-out.
- ip rule del is a partial match. In Linux, priority 15 prohibit protocol 242 without selectors also removes an unrelated rule with iif lo, fwmark, ipproto, tos or uidrange. Require unique exact live inventory under lock immediately before each command, no speculative inverse and no concurrent writers for protocol 242 or reserved priorities. Exercise a stale journal, narrow foreign rule replacing an expected barrier, and unowned duplicates. Check again after each command, explicitly document the unavoidable kernel race if a privileged writer violates the reservation.
- On stale receipt or uncertain activation do not depend on a working service or preexisting input attributes. Require independent v4 and v6 forwarding denial before retiring any claimed table. Retain private listener and DNS fences throughout, or first prove private listeners stopped, resolver paths safe and alternate access excluded. Preserve host INPUT and replies including SSH. No destruction of unrelated conntrack or fw4 rules. Keep independent readiness prerequisites separate from driving the daemon. If uncertainty cannot be resolved, keep barriers and report degradation rather than inventing ownership. Verify rescue paths after both abrupt process death and complete ruleset loss.
- netifd restart on OpenWrt 6.18.67 deletes external RPDB entries. Firewall restart can be independent. No recovery based on a single presumed surviving layer. Verify remaining evidence and reconcile conservatively. Boot and WAN control through separate components later.

## Review Focus

- Verify namespace and lifetime checks, trigger simulated loss between each pair of side effects, stale or corrupted journals, old engine liveness, uncertain submission, oversized echo, tool timeout, partial writes, persistent storage errors, signal termination, simultaneous changes and delayed stderr. No private listener exposed at any step. Explicit disarm needs both a guarded baseline and committed user choice, including after interrupted save.

---

### Task 1. Privileged adapters

**Files:** minos-core/src/{lib,transaction}.rs, minos-core/src/transaction/{run,linux,lock}.rs, minos-core/src/rpdb/classify.rs, minos-core/src/firewall/receipt.rs, minos-core/tests/transaction.rs, lab/test_transaction.py

- [ ] Negative tests for forged plan, command mutation, namespace mismatch, failed or blocked pipes, late stderr, truncated outputs, process timeout and uncertain commit. Test real nft, ip and kernel verification inside disposable namespaces.
- [ ] Add controller-private adapters for fixed bounded tool execution, nft check, echo+readback, bounded single-writer lifetime lock and individual typed group, route and rule operations and inverses. No validated type may be constructed out of arbitrary command lines. Preserve external evidence and restrict deletion. Verify ARM. Commit.

### Task 2. Crash-consistent journal and ownership

**Files:** minos-core/src/transaction{.rs,/journal.rs,/recover.rs}, minos-core/tests/journal.rs

- [ ] Red tests for pending, active and degraded states, malformed files, lock competition, old receipts, partial operation and replay under rollback. Avoid relying on an echo that might not have reached persistent storage before a crash.
- [ ] Implement a bounded journal with repair and controller-private transitions. Test kill between write, sync, rename and directory sync and attempts to take lifetime lock from competing controllers. Never open on indeterminate evidence. Reject previous boot and different namespace. Keep running evidence and retired identity separate. Support pending commit uncertainty. Verify ARM. Commit.

### Task 3. Staged transition and reconciliation

**Files:** minos-core/src/transaction{.rs,/journal.rs,/apply.rs}, minos-core/tests/transaction.rs, lab/test_transaction.py

- [ ] TDD partial kernel operations and service failure during protected reconciliation. Exercise Kill Switch toggles with packet capture throughout, lost netifd RPDB, fw4 reload and global flush in disposable tests.
- [ ] Implement protected sequence and integrate the journal with recovery and controller-private apply APIs. Handle session/engine cleanup under barrier before tightening ACL. Never open on indeterminate evidence. Verify kernel + ARM with test-only fixtures, request branch review.
