# Minos LuCI guidance Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans. Reuse the established QA and independent reviewer. Coordinator implements this isolated presentation branch.

**Goal:** Administrators can choose a workflow by scenario in LuCI without manually applying firewall rules. Document the acceptance criteria for all remaining views.

**Architecture:** Local, read-only scenario guidance beside the existing controls. The view requests review and confirmation through its typed host callbacks. The controller owns checks, application, verification and recovery. No browser shell access. No fictitious actions.

**Tech Stack:** LuCI JS, Bootstrap, Node and Chromium.

## Global Constraints
- TDD on the isolated workstation. No router operations. No install or configuration changes. No change to the subscriptions worktree or Rust state.
- Russian text for operators. Include when to apply, impact, result verification and a safe next action if unavailable. No general restart/flush button. Preserve keyboard access, narrow widths, polling, draft, permissions and explicit consent. Guide text cannot imply that the controller is already deployed.
- Existing CLI is optional and cannot be a dependency for routine operations. Standard OpenWrt firewall settings stay in LuCI.

## Review Focus
- Check traffic boundaries, clear distinction between pending and actual state, non-mutating help, accessibility, native look, no fabricated success or hidden privileged actions.

### Task 1. Operator guide and scenario disclosure

**Files:** docs/superpowers/specs/2026-12-16-minos-design.md, docs/luci.md, lab/ui/overview.test.cjs, luci-app-minos/htdocs/luci-static/resources/minos/overview.{js,css}

- [x] Add failing desktop and mobile tests for opening help without changes, state preservation over polling and availability in read-only mode.
- [x] Provide the scenario guide in Russian, update the spec and attach current scenarios to the overview. Run the full browser suite, inspect screenshots, obtain QA and independent review before integration.
