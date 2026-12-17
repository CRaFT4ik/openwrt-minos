//! Read-only import from a bounded, structured local export.
//! Only the Linux migration observer reads a fixed local UCI package.
//! Conversion never executes commands or accepts generated configuration.
mod compare;
#[cfg(target_os = "linux")]
pub mod migration;
mod passwall;
mod uci;
use crate::model::*;
use serde::Serialize;
use uci::Section;
pub use uci::Snapshot;

#[derive(Debug, PartialEq, Eq)]
pub enum ImportError {
    Limit,
    Malformed,
    Duplicate,
    Unsupported,
    InvalidPolicy,
}
use ImportError::*;
type Parsed<T> = Result<T, ImportError>;

#[derive(Debug, Serialize)]
pub struct Finding {
    pub section: Option<usize>,
    pub reason: &'static str,
    pub blocking: bool,
}
#[derive(Default, Serialize)]
pub struct Preview {
    pub mapped: Vec<usize>,
    pub ignored: Vec<Finding>,
    pub unsupported: Vec<Finding>,
    pub differences: Vec<&'static str>,
    #[serde(skip)]
    candidate: Option<Document>,
}
impl std::fmt::Debug for Preview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Preview")
            .field("mapped", &self.mapped)
            .field("ignored", &self.ignored)
            .field("unsupported", &self.unsupported)
            .field("differences", &self.differences)
            .finish()
    }
}
impl Preview {
    pub(crate) fn take_public(&mut self) -> Option<PublicDocument> {
        self.candidate.take().map(|d| d.public())
    }
    /// Only for the private transaction path. Review differences before applying.
    pub fn into_candidate(self) -> Option<Document> {
        self.candidate
    }
    fn difference(&mut self, reason: &'static str) {
        if !self.differences.contains(&reason) {
            self.differences.push(reason)
        }
    }
    fn ignore(&mut self, s: &Section, reason: &'static str) {
        self.ignored.push(Finding {
            section: Some(s.index),
            reason,
            blocking: false,
        })
    }
    fn unsupported(&mut self, section: Option<usize>, reason: &'static str, blocking: bool) {
        self.unsupported.push(Finding {
            section,
            reason,
            blocking,
        })
    }
}
pub fn preview(mut input: Snapshot) -> Parsed<Preview> {
    let mut report = Preview::default();
    let d = passwall::convert(&mut input.sections, &input.runtime, &mut report)?;
    d.validate().map_err(|_| InvalidPolicy)?;
    compare::check(&d, &input.runtime, &mut report)?;
    if !report.unsupported.iter().any(|f| f.blocking) {
        report.candidate = Some(d)
    }
    Ok(report)
}
