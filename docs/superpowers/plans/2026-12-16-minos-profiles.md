# Minos LuCI DNS and schedule editor Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** Manage resolver profiles, scheduling for existing subscriptions and component checks or updates through LuCI. Reuse typed confirmation and catalog service and avoid exposure of private endpoints and credentials.

**Architecture:** Public row projections for DNS, subscription schedules and updates. Preserve private fields on mutation by immutable identity. Show DNS fallback implications, provider dependency and schedule controls independently of actual executor readiness.

**Tech Stack:** Rust, LuCI, Chromium, OpenWrt.

## Global Constraints
- TDD on scoped commits, independent QA and review. No raw secrets in catalog, review, logs, errors or DOM. Offline only and no live router. Existing service authority, bounded payloads and checks are mandatory. No unrequested jobs, no system cron, no default updates. Distinguish storing intent from executing a job.
- DNS must support system, dnsmasq with local DoH, TCP upstream through node, existing private DoH preservation. New secret entry and rotation belong to separate write-only editor. Keep subscriptions private, respect blocked download routes and private source identity. Never discard unknown settings.

### Task 1. Resolver profiles and update schedules

**Files:** minos-core/src/draft*, minos-core/src/service*, minos-cli/src/rpc.rs, luci-app-minos, lab/ui, service tests and docs/luci.md.

- [x] Verify change/remove and reference validation, DNS options, absent tools and read-only views. Exercise schedules with weekdays, routes and disabled jobs, no private endpoint loss or leakage. Test Rust, browser and ARM.
- [x] Add forms, service operations and scenario instructions. Distinguish DNS dependencies and planning from active state. Independent QA and review.
