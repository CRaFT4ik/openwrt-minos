//! Client DNS only. The caller verifies the internal links and the shared
//! resolver on their local addresses (TCP and UDP port 53) under the apply
//! lock. Select Blocked before changing providers or losing readiness.
//! Coordinate other DNS redirects and mark writers before activation.
use super::{validate_name, Error, Policy};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fmt::Write;

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Forced,
    Blocked,
    Disabled,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capture {
    pub ingress: Vec<String>,
    pub mode: Mode,
    pub block_853: bool,
}

impl Capture {
    pub(super) fn validate(&self, p: &Policy) -> Result<(), Error> {
        let mut names = BTreeSet::new();
        if self.ingress.is_empty() {
            return Err(Error::Interface);
        }
        for dev in &self.ingress {
            validate_name(dev)?;
            if !names.insert(dev)
                || p.bypass.contains(dev)
                || !p.internal.iter().any(|l| &l.dev == dev)
            {
                return Err(Error::Interface);
            }
        }
        for link in &p.internal {
            if names.contains(&link.dev)
                && p.internal.iter().any(|other| {
                    other.dev != link.dev
                        && (other.contains(link.network) || link.contains(other.network))
                })
            {
                return Err(Error::Network);
            }
        }
        Ok(())
    }

    pub(super) fn render(&self, s: &mut String, p: &Policy, pins: &super::Bindings) {
        if self.mode == Mode::Disabled && !self.block_853 {
            return;
        }
        if self.block_853 || self.mode == Mode::Forced {
            writeln!(s, "add chain inet minos dns_check {{ type filter hook prerouting priority -90; policy accept; }}").unwrap();
        }
        if self.mode == Mode::Forced {
            writeln!(s, "add chain inet minos dns_nat {{ type nat hook prerouting priority -110; policy accept; }}").unwrap();
        }
        if pins.pinned() {
            for name in &self.ingress {
                self.render_scope(s, p, &pins.input(name));
            }
        } else {
            let names = self.ingress.join("\", \"");
            self.render_scope(s, p, &format!("iifname {{ \"{names}\" }}"));
        }
    }

    fn render_scope(&self, s: &mut String, p: &Policy, input: &str) {
        let scope = format!(
            "{input} meta mark & {:#x} == 0 meta l4proto {{ tcp, udp }}",
            p.trusted
        );
        let pre = format!("add rule inet minos pre {scope}");
        // NAT only evaluates the first packet. Verify the actual destination
        // after native DNAT even for established sessions with a stale binding.
        let post = format!("add rule inet minos dns_check {scope}");
        // No conntrack tuple exists for these packets. Test the wire port.
        let invalid = format!("{pre} ct state {{ invalid, untracked }} th dport");
        if self.block_853 {
            writeln!(s, "{invalid} 853 drop").unwrap();
            // A local service may stay local, but DNAT must not forward it.
            let dot = "ct direction original ct original proto-dst 853";
            writeln!(s, "{pre} {dot} fib daddr type != local drop").unwrap();
            writeln!(s, "{post} {dot} fib daddr type local return").unwrap();
            writeln!(s, "{post} {dot} drop").unwrap();
        }
        if self.mode == Mode::Disabled {
            return;
        }
        writeln!(s, "{invalid} 53 drop").unwrap();
        let request = "ct direction original ct original proto-dst 53";
        if self.mode == Mode::Blocked {
            writeln!(s, "{pre} {request} drop").unwrap();
            return;
        }
        // Never divert DNS to TPROXY, even when the resolver is down.
        writeln!(s, "{pre} {request} return").unwrap();
        // Preserve the address evaluated by INPUT for already local queries.
        writeln!(
            s,
            "add rule inet minos dns_nat {scope} {request} fib daddr type != local redirect to :53"
        )
        .unwrap();

        let check = format!("{post} {request}");
        writeln!(s, "{check} th dport 53 fib daddr type local return").unwrap();
        writeln!(s, "{check} drop").unwrap();
    }
}
