# Minos authenticated downloads Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans. Reuse the established developer, QA and independent reviewer.

**Goal:** Obtain complete authenticated subscription bytes via the operator's selected route, preserving the last working generation on every failure. Reuse the bounded download mechanism for authenticated component and database checks.

**Architecture:** Separate origin and address policy, wire protocol and stream selection. Controller passes route-bound DNS results and dialer, no ambient resolution, redirects, cookies or global network configuration. TLS uses rustls and approved local roots. Keep tokens out of diagnostics and require verified time. Controller scheduling, production resolver integration, component provenance and activation get independent gates.

**Tech Stack:** Rust stable Linux musl, rustls 0.23.49 with explicit aws_lc_rs provider (std, tls12, aws_lc_rs features, no defaults), strict HTTP/1.1 framing, synthetic CAs, disposable Linux namespaces. [HTTP framing](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3).

## Global Constraints
- TDD, independent QA and architecture review per task. Never contact an actual provider or router. No live credentials. No root privileges except ephemeral namespace setup. Root only in isolated unshare -n. Run test services as unprivileged user. No changes to host network or system trust store.
- HTTPS only. Keep escaped bytes of paths/queries intact. Reject ambiguous forms including userinfo, control injection, whitespace, invalid authority, invalid escapes and invalid ports. Require an explicit host. HTTPS defaults to 443. Accept valid custom ports and bracketed IPv6 literals. Absolute or root-relative redirects permitted with a hop cap. Restrict subscriptions to same origin. Approved database endpoints can redirect only to explicitly authorised hosts without secret headers. Never weaken TLS verification.
- Resolve once per hop through the selected resolver. Reject private, unspecified, loopback, link local, multicast, reserved or ambiguous destinations incl mapped forms and translation prefixes. Include local router and site network exclusions even with public addresses. Use conservative exclusions covering the [IANA IPv4 special-use registry](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml) and [IANA IPv6 special-use registry](https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml), including globally routable protocol special-purpose addresses unsuitable as public HTTPS sources. Address must remain pinned for direct or proxy requests. Require route evidence, never use ambient proxy variables or unmarked direct fallback. TLS identity remains original request host on each hop.
- Bound total elapsed monotonic time through DNS, connection, SOCKS, TLS, redirects and partial reads/writes. Bound headers, chunks, output, total wire bytes, concurrency and memory. No body streaming into live configuration. Require exact framing, reject truncated responses, contradictory lengths or encodings, partial content and unsupported compression. Authentication and complete response are required before producing a usable artifact. Never log raw network errors, user agents, device headers, labels, URLs, credentials or body bytes. No secrets in command lines, environment, temporary paths, Debug or Serialize.
- See subscription ledger header-contract.md. Preserve the effective imported user agent, with version evidence for the passwall2 sentinel. Do not send an HWID for 0 or missing. Sending hardware-derived identifiers requires explicit approval for that origin. Do not treat 1 as a literal device id. Never emulate insecure fetches. Treat legacy allowance as an unresolved migration warning until authenticated preflight succeeds. Keep failures visible in LuCI with actionable bounded reason codes. No shell actions.
- Only typed, source-bound artifacts reach refresh. Subscription URL and request parameters must belong to the exact approved revision. Do not allow direct downgrade when the selected node is down. Check and apply remain distinct. All admin workflows belong in LuCI.

## Review Focus
- Test no accidental direct route on DNS/transport failure, body truncation at a record boundary, no leaked headers across redirect, invalid CA, wrong name, expiry, SNI, IPv6, redirect loop, partial TLS record, stalled and slow streaming, oversized declarations and leading header whitespace. Exercise real isolated TLS and SOCKS alongside fault injection. Verify ARM64 musl.

### Task 1. Origin, route and request policy

**Files:** minos-core/src/{lib,download}.rs, minos-core/src/download/{origin,request}.rs, minos-core/tests/download.rs, Cargo.lock and manifests if needed.

- [x] TDD adversarial URL, IP, route and header cases, exact redirect and compatibility fixtures. Include mixed address answers and private local scope.
- [x] Implement bounded typed requests, source binding, redirect and address checks with private data handling. No network effect. Verify and commit.

### Task 2. Bounded HTTPS exchange

**Files:** minos-core/src/download/{http,tls}.rs, minos-core/src/download.rs, minos-core/tests/download.rs, lab/test_download.py, Cargo.lock and manifests.

- [x] TDD real TLS response fragmentation, body limits, transport errors, timeouts, unauthorised trust and redirect chains. Require positive controls with valid synthetic CA, length and chunked responses. Confirm no secrets in output.
- [x] Implement bounded authenticated exchange and complete response gate, secure default trust, no automatic alternate endpoints. Verify and commit.

### Task 3. Pinned transport and subscription handoff

**Files:** minos-core/src/download/{route,subscription}.rs, minos-core/src/download.rs, minos-core/tests/download.rs, lab/test_download.py and related refresh tests.

- [x] TDD direct socket mark, numeric SOCKS target, real synthetic TLS and DNS simulations, selected-route failure and stale jobs. Ensure check-only never mutates storage and malformed or truncated data cannot replace a profile.
- [x] Wire pinned direct and controlled SOCKS transports to subscription preview and staging under one budget. Verify IPv4, IPv6, ARM and commit. Clarify in README that node identity ignores label changes but keyword filtering always evaluates current labels. Request whole-branch review.
