//! Internal private document encoding. Never return the bytes through public APIs.
use crate::model::{Auth, Document, NodeSettings, Resolver};
use serde_json::{json, Value};
pub(crate) const MAX_DOCUMENT: u64 = 8 * 1024 * 1024;

// Keep the ordinary Serialize/Debug implementations masked. Only this
// private writer can restore the raw fields in the on-disk representation.
pub(crate) fn value(doc: &Document) -> serde_json::Result<Value> {
    fn auth(value: &mut Value, a: &Option<Auth>) {
        if let Some(a) = a {
            value["auth"] = json!({"username":a.username.0,"password":a.password.0});
        }
    }
    let mut value = serde_json::to_value(doc)?;
    for (i, node) in doc.nodes.iter().enumerate() {
        let settings = &mut value["nodes"][i]["settings"];
        match &node.settings {
            NodeSettings::Shunt { .. } => {}
            NodeSettings::Socks { host, auth: a, .. } => {
                settings["socks"]["host"] = json!(host.0);
                auth(&mut settings["socks"], a);
            }
            NodeSettings::VlessRealityVision(v) => {
                let fields = &mut settings["vless_reality_vision"];
                fields["host"] = json!(v.host.0);
                fields["uuid"] = json!(v.uuid.0);
                fields["sni"] = json!(v.sni.0);
                fields["public_key"] = json!(v.public_key.0);
                fields["short_id"] = json!(v.short_id.0);
                fields["spider_x"] = json!(v.spider_x.as_ref().map(|s| &s.0));
            }
        }
    }
    for (i, l) in doc.listeners.iter().enumerate() {
        auth(&mut value["listeners"][i], &l.auth);
    }
    for (i, d) in doc.dns.iter().enumerate() {
        if let Resolver::Doh { endpoint, .. } = &d.resolver {
            value["dns"][i]["resolver"]["doh"]["endpoint"] = json!(endpoint.0);
        }
    }
    for (i, s) in doc.subscriptions.iter().enumerate() {
        let row = &mut value["subscriptions"][i];
        row["url"] = json!(s.url.0);
        row["hwid"] = json!(s.hwid.as_ref().map(|s| &s.0));
        row["user_agent"] = json!(s.user_agent.as_ref().map(|s| &s.0));
        row["include"] = s.include.iter().map(|s| json!(s.0)).collect();
        row["exclude"] = s.exclude.iter().map(|s| json!(s.0)).collect();
    }
    value["health"]["probe"] = json!(doc.health.probe.as_ref().map(|s| &s.0));
    Ok(value)
}

#[cfg(target_os = "linux")]
pub(crate) fn encode(doc: &Document) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(&value(doc)?)
}

/// Count the exact private representation before import expands inherited
/// lists. The revision is assigned later, so reserve the largest possible one.
pub(crate) fn fits_import(doc: &Document, extra: usize) -> bool {
    struct Budget(u64);
    impl std::io::Write for Budget {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_sub(buf.len() as u64)
                .ok_or(std::io::ErrorKind::WriteZero)?;
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let Some(remaining) = MAX_DOCUMENT.checked_sub(extra as u64) else {
        return false;
    };
    let Ok(mut v) = value(doc) else {
        return false;
    };
    v["revision"] = json!(u64::MAX);
    serde_json::to_writer(Budget(remaining), &v).is_ok()
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    #[test]
    fn exact_private_budget_reserves_revision_growth() {
        let mut d = Document::default();
        d.health.probe = Some("https://private.invalid/a".into());
        let mut final_doc = d.clone();
        final_doc.revision = u64::MAX;
        let remaining = MAX_DOCUMENT as usize - encode(&final_doc).unwrap().len();
        assert!(fits_import(&d, remaining));
        assert!(!fits_import(&d, remaining + 1));
        assert!(!fits_import(&d, usize::MAX));
    }
}
