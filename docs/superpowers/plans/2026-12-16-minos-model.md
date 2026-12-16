# Minos policy and import Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the versioned Minos configuration, safe PassWall2 migration and read-only CLI with an offline test path.

**Architecture:** Typed policy with stable IDs and ordered references. Secret-bearing objects remain local to the root service. A single validated transaction materializes policy and secrets, and a public projection is shared between the CLI and LuCI.

**Tech Stack:** Rust 1.91.1, serde, serde_json, OpenWrt UCI through local structured export, Linux filesystem operations.

**Spec:** [Design](../specs/2026-12-16-minos-design.md) and [migration baseline](../specs/2026-12-16-migration-baseline.md)

## Global Constraints

- OpenWrt SNAPSHOT r39407-e526d44ff3, aarch64_cortex-a53. Verify x86_64 + aarch64 musl in isolation. No production changes.
- No secrets in command lines, errors, diffs, logs, reports or live test fixtures. Synthetic credentials only.
- Each task follows failing behavioral test → code → independent QA → independent architecture and quality review → fixes and recheck. Commit per task.
- Keep the Kill Switch checkbox independent of client and router VPN. Local proxies use native INPUT policy.

## Review Focus

- A false Kill Switch flag must round trip unchanged through schema migration.
- Missing node references cannot silently become direct.
- Overlapping wildcard, dual-stack and specific listener addresses cannot be activated.
- A multiline UCI value or hostile name cannot inject code or be truncated unnoticed.
- Interruption during commit must leave exactly one intact active revision and never publish a partial secret set.

---

### Task 1. Versioned policy and public projection

**Files:** minos-core/src/model/{mod,policy,validate,view}.rs, minos-core/src/lib.rs, minos-core/tests/model.rs and synthetic fixtures.

**Interfaces:** model::Document::validate(&self) -> Result<(), Vec<Issue>>, Document::public(&self) -> PublicDocument. v1 uses ordered rule and ACL arrays, stable IDs for nodes, routing profiles, listeners and subscriptions. Version and revision are explicit.

- [ ] Write test_false_switch_persists, test_dangling_reference, test_profile_cycle, test_listener_collisions and test_public_redaction. Assert explicit false, rejected cycles and missing references, rejected wildcard overlap, separate TCP/UDP spaces, masked public view and errors. Test the default mixed listener and a separate HTTP alias at 10802 with no duplicate sockets.
- [ ] Run cargo test --test model and record failures before implementation.
- [ ] Define typed VLESS REALITY Vision, SOCKS and shunt settings, grouped rule alternatives, profiles, source/bridge/port ACLs, DNS profiles, scheduled subscriptions and updates, health and log choices. Include listener exposure and route mode without duplicating firewall ACLs. Bound collections, parse exact addresses, ranges, selectors, prefixes and match types. Enforce unique nonempty IDs and ordering. Do not expose secret raw Debug or serialized values via the public API.
- [ ] Run cargo test --workspace --locked and clippy for all targets. Require success.
- [ ] Commit model and tests.

### Task 2. Read-only import

**Files:** minos-core/src/import/{mod,uci,passwall,compare}.rs, minos-core/tests/import.rs, sanitized test profiles.

**Interfaces:** import::preview(input: Snapshot) -> Result<Preview, ImportError>. Privacy-safe Preview includes mapped, ignored with reason and unsupported with blocking flag. A candidate may only proceed when no active behavior is unaccounted for.

- [ ] Write test_effective_profile, test_disabled_rules, test_multiline_and_unknown, test_dns_path_change, test_direct_alias and test_redaction. Assert 10 nodes (7 VLESS, 1 SOCKS, 2 shunt), 11 rule definitions, 5 ACLs, 1 subscription, 2 active bridge exceptions and 3 listening ports. Assert decoded active rules correspond to ordered DNS 4 domains/9 IPs, torrent, advertising, private, WARP 17 domains, Germany 4 domains, blocked before RU and default. Preserve distinct IP and domain alternatives. Unassigned Canary and sanctions rules must stay unassigned.
- [ ] Run cargo test --test import before implementation and verify failures.
- [ ] Parse structured UCI sections with explicit order and duplicate checks, compare runtime summaries without importing generated executable content. Preserve raw Vision profile settings, fragment enabled for tlshello with lengths and maxSplit 100-200 and delays 10-20, noise disabled, sniffing routeOnly, FakeDNS, bootstrap, EDNS client subnet, three DNS host mappings, GeoView, filtering mode 5, Friday 04:00 subscription and Saturday 06:00 geo schedules. Distinguish stale week_update/time_update keys from current fields. Preserve start delay 20s, never delay the transit guard. Accept direct 10801 and dedicated 10802 with explicit firewall authority. Keep insecure subscription fetch options visible as unsupported for automatic update. Report insecure TLS, observed bridge override, changed DNS semantics and timing as reviewable differences. Never execute shell in response to imported data. Refuse ambiguous, oversized or unknown active configurations.
- [ ] Run cargo test --workspace. Verify hostile secret canaries absent from diagnostics and preview.
- [ ] Commit importer, sanitized evidence and tests.

### Task 3. Revision and private storage

**Files:** minos-core/src/store.rs, minos-core/tests/store.rs and minos-core/src/lib.rs.

**Interfaces:** store::Store::open(root: &Path) -> Result<Store, StoreError>, load(), stage(candidate, expected_revision), confirm(revision), rollback(revision). Revision conflicts return a typed conflict. This block does not enable routing.

- [ ] Write test_concurrent_writer, test_symlink, test_mode_0600 and crash injection at each sync and rename. Reopen after every failure and assert old or complete new policy and secrets. Reject stale confirmation after rollback, untrusted ownership, unsupported future schema and multiple concurrent applies.
- [ ] Run cargo test --test store and observe failure.
- [ ] Implement exclusive lock, private directory and file creation, no symlink following, bounded load, durable immutable generations, atomic pointers, fsync, last confirmed pointer, boot recovery of unconfirmed changes and bounded GC. Use caller-supplied synthetic root only in tests.
- [ ] Verify under Linux with subprocess contention, fresh startup, real file modes and interruption. Run cargo test --workspace --locked.
- [ ] Commit storage and crash tests.

### Task 4. CLI and structured read-only interface

**Files:** minos-cli/Cargo.toml, minos-cli/src/main.rs, minos-core/src/api.rs, minos-cli/tests/preview.rs, Cargo.toml and Cargo.lock.

**Interfaces:** minos-cli check and minos-cli import passwall2 --preview read bounded data on stdin. Shared typed request and response for subsequent rpcd adapter. All outputs route through the public projection.

- [ ] Write test_good_preview, test_invalid_exit, test_oversize_stdin and test_secret_absent_from_stderr. Verify no file writes for preview and no accidental application.
- [ ] Run cargo test -p minos-cli and observe missing commands.
- [ ] Implement bounded JSON framing without arbitrary shell, explicit command grammar, nonzero exit on blocking errors, human-readable and JSON views sharing issue codes. Later service integration must route live changes through authorized rpcd.
- [ ] Run workspace tests and clippy, execute the identical synthetic request under native Linux and qemu-aarch64 with both musl builds. Require same public JSON.
- [ ] Commit CLI, run whole-branch review and retain unresolved integration gates.
