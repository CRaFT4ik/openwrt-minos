# PassWall2 local proxy routing Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Reuse team.

**Goal:** Compare generated local proxy protocols, bind addresses and output policies before staging a PassWall2 migration. An extra SOCKS/HTTP listener is direct only when the generated profile agrees.

**Architecture:** Read the same fixed trusted local files as the owner plan. Use exact Xray inbound and outbound schemas from the installed PassWall2 release. Validate main and additional profiles without running commands from the configuration. Keep TCP ownership, wildcard family ambiguity, protocol/settings, and actual egress as separate facts. Fail closed on ambiguous routing, file changes or unsupported credentials. Return bounded status only, no raw files, names or keys.

**Tech Stack:** Rust, OpenWrt, LuCI, Xray.

### Task 1. Verify proxy paths
- [ ] Capture actual startup output with a separate direct alias and HTTP port. Check real local SOCKS, HTTP CONNECT and host binding under ARM.
- [ ] Test malformed and conflicting listener protocols, bind, ports, routing priority, tag collisions and unknown exits.
- [ ] Add read-only comparison and expose in LuCI. Confirm real guest and changed profile.
- [ ] Independent QA and architecture review before integration.
