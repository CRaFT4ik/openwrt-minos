//! Offline, one pending review per authenticated editor. No persistence or activation.
mod access;
mod sources;
#[cfg(target_os = "linux")]
pub use access::Catalog;
#[cfg(target_os = "linux")]
pub(crate) use access::Section;
pub(crate) const MAX_EDIT: usize = 4096;
#[cfg(target_os = "linux")]
pub(crate) const MAX_REPLY: usize = 8192;
use crate::model::Document;
use serde::{
    de::{value::MapAccessDeserializer, DeserializeOwned, MapAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use std::{fmt, io::Read};
use DraftError::*;

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DraftError {
    Malformed,
    Conflict,
    NoChanges,
    ExpiredEdit,
    DisarmRequired,
    AccessRequired,
    Unavailable,
}

const VERSION: u8 = 1;

// Force object syntax at both levels. Forward the map directly to serde so
// duplicate keys remain visible to the derived struct deserializers.
fn object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    struct Object<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("object")
        }
        fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }
    d.deserialize_map(Object(std::marker::PhantomData))
}

pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, DraftError> {
    decode_limit(bytes, 1024)
}
pub(crate) fn decode_limit<T: DeserializeOwned>(
    bytes: &[u8],
    limit: usize,
) -> Result<T, DraftError> {
    if bytes.len() > limit {
        return Err(Malformed);
    }
    let mut d = serde_json::Deserializer::from_slice(bytes);
    let value = object(&mut d).map_err(|_| Malformed)?;
    d.end().map_err(|_| Malformed)?;
    Ok(value)
}

fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Patch {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    client_vpn: Option<bool>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    router_vpn: Option<bool>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    kill_switch: Option<bool>,
    #[serde(
        default,
        deserialize_with = "access::some_object",
        skip_serializing_if = "Option::is_none"
    )]
    row: Option<Box<access::Row>>,
}
impl Patch {
    fn candidate(
        &self,
        active: &Document,
        private: Option<&sources::Input>,
    ) -> Result<Document, DraftError> {
        if let Some(row) = &self.row {
            return row.apply(active, private);
        }
        let mut next = active.clone();
        next.client_vpn = self.client_vpn.unwrap_or(active.client_vpn);
        next.router_vpn = self.router_vpn.unwrap_or(active.router_vpn);
        next.kill_switch = self.kill_switch.unwrap_or(active.kill_switch);
        Ok(next)
    }
    fn flags(&self) -> bool {
        self.client_vpn.is_some() || self.router_vpn.is_some() || self.kill_switch.is_some()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Edit {
    version: u8,
    base_revision: String,
    #[serde(deserialize_with = "object")]
    patch: Patch,
    #[serde(default, deserialize_with = "access::some_object")]
    private: Option<sources::Input>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    version: u8,
    base_revision: String,
    edit_id: String,
    #[serde(default, deserialize_with = "present")]
    acknowledge_disarm: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    acknowledge_access: Option<bool>,
}

fn check(version: u8, base: &str, active: &Document) -> Result<(), DraftError> {
    let revision = base.parse::<u64>().map_err(|_| Malformed)?;
    if version != VERSION || revision.to_string() != base {
        return Err(Malformed);
    }
    if active.revision != revision {
        return Err(Conflict);
    }
    Ok(())
}

#[derive(Default)]
pub struct Draft {
    pending: Option<Pending>,
}

// Only the public summary is cloned into the RPC reply.
struct Pending {
    review: Review,
    private: Option<sources::Input>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    version: u8,
    base_revision: String,
    edit_id: String,
    changes: Patch,
    warnings: Vec<String>,
}

#[cfg(target_os = "linux")]
impl Review {
    pub(crate) fn valid(&self) -> bool {
        let patch = &self.changes;
        let disarm = patch.kill_switch == Some(false);
        self.version == VERSION
            && self
                .base_revision
                .parse::<u64>()
                .is_ok_and(|v| v.to_string() == self.base_revision)
            && self.edit_id.len() == 32
            && self
                .edit_id
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            && (patch.flags() != patch.row.is_some())
            && if let Some(row) = &patch.row {
                row.valid() && self.warnings == ["access_change"]
            } else if disarm {
                self.warnings == ["disarm_kill_switch"]
            } else {
                self.warnings.is_empty()
            }
    }
}
impl fmt::Debug for Review {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Review(..)")
    }
}

impl Draft {
    #[cfg(target_os = "linux")]
    pub(crate) fn has_private(&self) -> bool {
        self.pending.as_ref().is_some_and(|p| p.private.is_some())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn matches(&self, id: &str) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|r| r.review.edit_id == id)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn superseded(&self, bytes: &[u8]) -> bool {
        decode::<Approval>(bytes).is_ok_and(|a| !self.matches(&a.edit_id))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn section(&self) -> Option<Section> {
        Some(self.pending.as_ref()?.review.changes.row.as_ref()?.section)
    }

    /// Replacing even a rejected edit invalidates every earlier review.
    pub fn review(&mut self, active: &Document, bytes: &[u8]) -> Result<&Review, DraftError> {
        self.review_candidate(active, bytes)
            .map(|(review, _)| review)
    }

    // The full preview remains local to validation. Only Review may cross RPC.
    pub(crate) fn review_candidate(
        &mut self,
        active: &Document,
        bytes: &[u8],
    ) -> Result<(&Review, Document), DraftError> {
        self.pending = None;
        let Edit {
            version,
            base_revision,
            mut patch,
            private,
        } = decode_limit(bytes, MAX_EDIT)?;
        if patch.row.is_none() && (bytes.len() > 1024 || private.is_some()) {
            return Err(Malformed);
        }
        check(version, &base_revision, active)?;
        if let Some(row) = &patch.row {
            if patch.flags() {
                return Err(Malformed);
            }
            row.check_wire(bytes)?;
        }
        patch.client_vpn = patch.client_vpn.filter(|v| *v != active.client_vpn);
        patch.router_vpn = patch.router_vpn.filter(|v| *v != active.router_vpn);
        patch.kill_switch = patch.kill_switch.filter(|v| *v != active.kill_switch);
        if !patch.flags() && patch.row.is_none() {
            return Err(NoChanges);
        }
        let candidate = patch.candidate(active, private.as_ref())?;
        let mut warnings = Vec::new();
        if patch.row.is_some() {
            warnings.push("access_change".into());
        }
        if patch.kill_switch == Some(false) {
            warnings.push("disarm_kill_switch".into());
        }
        let mut nonce = [0; 16];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut nonce))
            .map_err(|_| Unavailable)?;
        let review = Review {
            version,
            base_revision,
            edit_id: format!("{:032x}", u128::from_be_bytes(nonce)),
            changes: patch,
            warnings,
        };
        Ok((
            &self.pending.insert(Pending { review, private }).review,
            candidate,
        ))
    }

    /// Consumes the reviewed edit even on failure. The caller must stage the
    /// private candidate against this same revision under the store lock.
    pub fn prepare(&mut self, active: &Document, bytes: &[u8]) -> Result<Document, DraftError> {
        let Pending { review, private } = self.pending.take().ok_or(ExpiredEdit)?;
        let approval: Approval = decode(bytes)?;
        check(approval.version, &approval.base_revision, active)?;
        if approval.base_revision != review.base_revision || approval.edit_id != review.edit_id {
            return Err(ExpiredEdit);
        }
        let changes = review.changes;
        if changes.kill_switch == Some(false) {
            if approval.acknowledge_disarm != Some(true) {
                return Err(DisarmRequired);
            }
        } else if approval.acknowledge_disarm.is_some() {
            return Err(Malformed);
        }
        if changes.row.is_some() {
            if approval.acknowledge_access != Some(true) {
                return Err(AccessRequired);
            }
        } else if approval.acknowledge_access.is_some() {
            return Err(Malformed);
        }
        changes.candidate(active, private.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Auth;

    #[test]
    fn private_values_survive_without_a_masked_round_trip() {
        let mut active = Document::default();
        active.listeners[0].auth = Some(Auth {
            username: "synthetic".into(),
            password: "marker".into(),
        });
        let mut draft = Draft::default();
        let review = draft
            .review(
                &active,
                br#"{"version":1,"base_revision":"0","patch":{"router_vpn":true}}"#,
            )
            .unwrap();
        let approval =
            serde_json::json!({"version":1,"base_revision":"0","edit_id":review.edit_id});
        let candidate = draft
            .prepare(&active, approval.to_string().as_bytes())
            .unwrap();
        let auth = candidate.listeners[0].auth.as_ref().unwrap();
        assert_eq!(auth.username.0, "synthetic");
        assert_eq!(auth.password.0, "marker");
    }
}
