# Minos OpenWrt APK delivery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** Build installable Minos APKs and a locally verifiable feed, preserving UCI and persistent state on upgrade.

**Architecture:** Compile the normal CLI, daemon and rpcd plugin with Cargo's locked dependency graph for musl, stage a fixed manifest and use OpenWrt apk-tools from the ImageBuilder. The release build must have no guest controller, rescue fixture, stand-in service or embedded credentials. Produce minos-core, minos-cli and luci-app-minos. No implicit activation. Validate package identity and signatures, ownership, modes, dependency versions and file boundaries. Exercise install and upgrade in a disposable root.

**Tech Stack:** Rust, Python 3, OpenWrt apk-tools 3, ARM64 musl.

## Global Constraints
- TDD on scoped commits. Independent QA and architecture review. Local packages only. Test signing keys generated for disposable test roots only. Never install on the router or publish keys. Never disable, restart or modify third-party services. Test with the official OpenWrt toolchain in isolated temporary directories. Do not mix local packaging with trust decisions for automatic remote updates.

### Task 1. Signed OpenWrt packages

**Files:** openwrt, lab, README.md.

- [ ] Exercise the signed package set in a clean simulated root, test tamper, dependency and upgrade behavior, reject lab binaries, verify release contents and modes.
- [ ] Build and verify the actual packages and index. Document reproducible build inputs and current commissioning limits. Obtain QA and independent review before integration.
