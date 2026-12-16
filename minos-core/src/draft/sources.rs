//! Inputs are kept in the editor's pending draft and never in a Review.
use super::{present, DraftError, DraftError::*};
use crate::model::{Node, NodeSettings, Route, Schedule, Secret, Subscription, Vision, Weekday};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(super) enum Input {
    Link { link: Secret },
    Socks { host: Secret, port: u16 },
    Feed { url: Secret },
}

#[derive(Clone, Copy, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Vless,
    Socks,
    Shunt,
    Feed,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Summary {
    pub id: String,
    kind: Kind,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    profile: Option<String>,
}

// Comparing the masked public representation alone would lose rotations
// of the endpoint, credentials, REALITY key or spider path.
fn same_link(a: &Vision, b: &Vision) -> Result<bool, DraftError> {
    Ok(a.host.0 == b.host.0
        && a.uuid.0 == b.uuid.0
        && a.sni.0 == b.sni.0
        && a.public_key.0 == b.public_key.0
        && a.short_id.0 == b.short_id.0
        && a.spider_x.as_ref().map(|s| &s.0) == b.spider_x.as_ref().map(|s| &s.0)
        && serde_json::to_vec(a).map_err(|_| Malformed)?
            == serde_json::to_vec(b).map_err(|_| Malformed)?)
}

impl Summary {
    pub fn valid(&self, feed: bool) -> bool {
        (self.kind == Kind::Feed) == feed && self.profile.is_some() == (self.kind == Kind::Shunt)
    }

    pub fn node(&self, old: Option<&Node>, input: Option<&Input>) -> Result<Node, DraftError> {
        let settings = match (self.kind, input) {
            (Kind::Vless, Some(Input::Link { link })) => NodeSettings::VlessRealityVision(
                crate::subscription::manual_link(&link.0).ok_or(Malformed)?,
            ),
            (Kind::Socks, Some(Input::Socks { host, port })) => NodeSettings::Socks {
                host: host.clone(),
                port: *port,
                auth: None,
            },
            (Kind::Shunt, None) => NodeSettings::Shunt {
                profile: self.profile.clone().ok_or(Malformed)?,
            },
            _ => return Err(Malformed),
        };
        if let Some(old) = old {
            let same = match (&old.settings, &settings) {
                (
                    NodeSettings::Socks {
                        host: a,
                        port: p,
                        auth: None,
                    },
                    NodeSettings::Socks {
                        host: b, port: q, ..
                    },
                ) => a.0 == b.0 && p == q,
                (NodeSettings::Shunt { profile: a }, NodeSettings::Shunt { profile: b }) => a == b,
                (NodeSettings::VlessRealityVision(a), NodeSettings::VlessRealityVision(b)) => {
                    same_link(a, b)?
                }
                _ => return Err(Malformed),
            };
            if same {
                return Err(NoChanges);
            }
        }
        Ok(Node {
            id: self.id.clone(),
            subscription: None,
            settings,
        })
    }

    pub fn feed(
        &self,
        old: Option<&Subscription>,
        input: Option<&Input>,
    ) -> Result<Subscription, DraftError> {
        let Some(Input::Feed { url }) = input else {
            return Err(Malformed);
        };
        let pinned = old
            .filter(|s| s.hwid.is_some() || s.user_agent.is_some())
            .map(|s| s.url.0.as_str());
        if !crate::download::accepts_feed_url(&url.0, pinned) {
            return Err(Malformed);
        }
        if let Some(old) = old {
            if old.url.0 == url.0 {
                return Err(NoChanges);
            }
            return Ok(Subscription {
                url: url.clone(),
                ..old.clone()
            });
        }
        Ok(Subscription {
            id: self.id.clone(),
            url: url.clone(),
            hwid: None,
            user_agent: None,
            schedule: Schedule {
                check: false,
                automatic: false,
                weekday: Weekday::Daily,
                hour: 0,
                minute: 0,
                route: Route::Direct,
            },
            filter_mode: 0,
            include: Vec::new(),
            exclude: Vec::new(),
        })
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum DetailKind {
    Socks,
    Shunt,
    VlessRealityVision,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Details {
    id: String,
    subscription: Option<String>,
    kind: DetailKind,
    insecure: bool,
    fingerprint: Option<crate::model::Fingerprint>,
    profile: Option<String>,
}
#[cfg(target_os = "linux")]
impl From<&Node> for Details {
    fn from(n: &Node) -> Self {
        let (kind, insecure, fingerprint, profile) = match &n.settings {
            NodeSettings::Socks { .. } => (DetailKind::Socks, false, None, None),
            NodeSettings::Shunt { profile } => {
                (DetailKind::Shunt, false, None, Some(profile.clone()))
            }
            NodeSettings::VlessRealityVision(v) => (
                DetailKind::VlessRealityVision,
                v.allow_insecure,
                Some(v.fingerprint_override.unwrap_or(v.fingerprint)),
                None,
            ),
        };
        Self {
            id: n.id.clone(),
            subscription: n.subscription.clone(),
            kind,
            insecure,
            fingerprint,
            profile,
        }
    }
}
