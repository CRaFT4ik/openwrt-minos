use super::Error;
use serde_json::Value;
use std::collections::BTreeMap;

pub(super) struct Transport {
    pub tag: String,
    pub timeout_secs: Option<u16>,
    pub insecure_accepted: bool,
}

/// Contains credentials. Only write to a private, trusted sink.
pub struct PrivateConfig {
    pub(super) config: Value,
    pub(super) nodes: BTreeMap<String, Transport>,
}
impl PrivateConfig {
    pub fn node_tag(&self, id: &str) -> Option<&str> {
        self.nodes.get(id).map(|t| t.tag.as_str())
    }
    pub fn insecure_accepted(&self, id: &str) -> bool {
        self.nodes.get(id).is_some_and(|t| t.insecure_accepted)
    }
    pub fn timeout_secs(&self, id: &str) -> Option<u16> {
        self.nodes.get(id)?.timeout_secs
    }
    pub fn write_private(&self, sink: impl std::io::Write) -> Result<(), Error> {
        serde_json::to_writer(sink, &self.config).map_err(|_| Error::Write)
    }
}
