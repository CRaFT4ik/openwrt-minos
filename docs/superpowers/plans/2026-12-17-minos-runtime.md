# Minos runtime on clean OpenWrt

Goal: activate Minos from the normal LuCI service on a commissioned router, with no dependency on legacy software or an isolated build.

1. Add a typed admission decision to the daemon factory. Keep read-only diagnostics and a concrete blocker for an uncommissioned or unsuitable host. Reject guest credentials and incomplete or changed evidence. The image owner supplies trusted dependencies and exclusive control of the network namespace. The first activation must be deliberate. Fresh journal initialization requires a pristine store and no witnesses. A missing journal on an established installation always enters recovery.
2. Share the existing engine, listener and transition checks across the daemon and the isolated harness. Bind product grants to current netifd/kernel identity, DNS, engine integrity and the protected startup contract. Use normal journal, Machine, Adapter and rescue handoff. No synthetic traffic endpoints, marker files, feed permission or silent route substitution in product builds.
3. Exercise the minimal supported layout end to end with real OpenWrt in a disposable VM. Verify standby, startup, LuCI edits, traffic, failure and restart. Keep unsupported layouts blocked. Extend the topology contract separately for dynamic WAN, DSA conduits and independently owned Docker bridges. Keep those conditions visible until tested.

Use red/green Rust tests for admission, dependency drift, layout conflicts and initialization versus recovery. Run default and all-feature build checks. The integration owner covers browser, packaging and ARM. Never touch the physical router.
