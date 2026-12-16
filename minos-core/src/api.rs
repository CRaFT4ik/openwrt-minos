//! Offline read-only API. Each method accepts one JSON object followed by EOF.
//! Live writes require a separate, authorized rpcd path.
use crate::{
    import::{preview, ImportError, Preview, Snapshot},
    model::{Document, Issue, PublicDocument},
};
use serde::Serialize;
use std::io::Read;

const MAX_BYTES: u64 = 4 * 1024 * 1024;

pub enum Request {
    Check,
    PreviewPasswall2,
}

#[derive(Serialize, Default)]
pub struct Response {
    pub policy: Option<PublicDocument>,
    pub issues: Vec<Issue>,
    pub preview: Option<Preview>,
}

impl Response {
    pub fn success(&self) -> bool {
        self.policy.is_some()
    }

    pub fn usage() -> Self {
        Self::error("usage")
    }

    fn error(code: &'static str) -> Self {
        Self {
            issues: vec![Issue {
                field: "request",
                index: None,
                code,
            }],
            ..Self::default()
        }
    }
}

impl Request {
    pub fn execute(self, input: impl Read) -> Response {
        let mut bytes = Vec::new();
        if input.take(MAX_BYTES + 1).read_to_end(&mut bytes).is_err() {
            return Response::error("read_error");
        }
        if bytes.len() as u64 > MAX_BYTES {
            return Response::error("limit");
        }
        // serde also permits positional arrays for structs. Require an object.
        if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
            return Response::error("malformed");
        }
        match self {
            Self::Check => {
                let Ok(doc) = serde_json::from_slice::<Document>(&bytes) else {
                    return Response::error("malformed");
                };
                match doc.validate() {
                    Ok(()) => Response {
                        policy: Some(doc.public()),
                        ..Response::default()
                    },
                    Err(issues) => Response {
                        issues,
                        ..Response::default()
                    },
                }
            }
            Self::PreviewPasswall2 => match Snapshot::decode(&bytes).and_then(preview) {
                Ok(mut report) => Response {
                    policy: report.take_public(),
                    preview: Some(report),
                    issues: vec![],
                },
                Err(error) => Response::error(match error {
                    ImportError::Limit => "limit",
                    ImportError::Malformed => "malformed",
                    ImportError::Duplicate => "duplicate",
                    ImportError::Unsupported => "unsupported",
                    ImportError::InvalidPolicy => "invalid_policy",
                }),
            },
        }
    }
}
