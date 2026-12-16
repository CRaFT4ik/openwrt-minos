# Minos native OpenWrt backup Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** A normal sysupgrade configuration archive preserves private Minos settings, selected generations, recovery records, schedule and versioned geodata, including when the existing auto-backup runs. Runtime authority and temporary sockets never belong in the archive. Keep the existing administrator's sysupgrade.conf untouched.

**Architecture:** Use the firmware's standard package keep.d mechanism in minos-core. Validate the package and real ARM sysupgrade -l and -b on an isolated guest. Prove restoration of a coherent quiescent copy by running the same ordinary service with owner-only modes. Document limits of live multi-file archives and absent binaries after firmware updates, archive confidentiality, storage and model compatibility. Do not silently restore runtime grants or repair untrusted input.

**Tech Stack:** OpenWrt sysupgrade, apk-tools, procd, Rust.

## Global Constraints
- TDD on scoped commits. Independent QA and architecture review. Isolated synthetic guest only. No router operations. No actual firmware image or reboot. Never export secrets. No added cron or user-managed file edits. No writes into other packages.
- Avoid additional state replicas. Preserve directory modes and ensure unavailable, malformed and stale state still fail closed.

### Task 1. Include private persistent state in native archives
- [ ] Prove the omission via a failing package assertion. Include only persistent state in a native package-owned keep file.
- [ ] Test real signed install and upgrade and exercise native sysupgrade list, backup and isolated restore. Verify nested modes, contents and service behavior.
- [ ] Add concise user guidance on what is included and limits of a running snapshot.
- [ ] Independent QA and architecture and quality review before merge.
