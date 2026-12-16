//! Public recovery diagnostics. A ticket identifies one acknowledged
//! exhaustion window. Only rpcd apply authority may spend it.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Phase {
    Idle,
    Unavailable,
    Waiting,
    Exhausted,
    Queued,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Cause {
    None,
    Peer,
    Engine,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryStatus {
    pub(crate) revision: String,
    pub(crate) state: Phase,
    pub(crate) cause: Cause,
    pub(crate) direct: bool,
    pub(crate) attempt: u8,
    pub(crate) seconds: u8,
    pub(crate) ticket: Option<String>,
}
fn canonical(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
}
impl RecoveryStatus {
    pub(crate) fn inactive(revision: u64, active: bool) -> Self {
        Self {
            revision: revision.to_string(),
            state: if active {
                Phase::Idle
            } else {
                Phase::Unavailable
            },
            cause: Cause::None,
            direct: false,
            attempt: 0,
            seconds: 0,
            ticket: None,
        }
    }
    pub(crate) fn valid(&self) -> bool {
        if self.seconds > 60
            || !self
                .revision
                .parse::<u64>()
                .is_ok_and(|v| v.to_string() == self.revision)
        {
            return false;
        }
        let busy = self.cause != Cause::None;
        match self.state {
            Phase::Idle | Phase::Unavailable => {
                !busy
                    && !self.direct
                    && self.seconds == 0
                    && self.attempt == 0
                    && self.ticket.is_none()
            }
            Phase::Waiting => busy && (1..=5).contains(&self.attempt) && self.ticket.is_none(),
            Phase::Queued => {
                busy && self.attempt == 5 && self.seconds == 0 && self.ticket.is_none()
            }
            Phase::Exhausted => {
                busy && self.attempt == 5
                    && self
                        .ticket
                        .as_ref()
                        .is_none_or(|t| self.seconds == 0 && canonical(t))
            }
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    revision: String,
    ticket: String,
}
impl Controller {
    pub(super) fn recovery_status(&mut self, doc: &Document) -> Result<RecoveryStatus, Error> {
        let state = self.runtime.recovery(doc);
        if !state.valid() || state.revision != doc.revision.to_string() {
            return Err(Error::Unavailable);
        }
        Ok(state)
    }
    pub(super) fn reconnect(
        &mut self,
        doc: &Document,
        scope: Option<Scope>,
        payload: &[u8],
        end: Duration,
    ) -> Result<Reply, Error> {
        scope.ok_or(Error::Denied)?;
        let request: Request = decode(payload)?;
        if !canonical(&request.ticket)
            || !request
                .revision
                .parse::<u64>()
                .is_ok_and(|v| v.to_string() == request.revision)
        {
            return Err(Error::Malformed);
        }
        if request.revision != doc.revision.to_string() {
            return Err(Error::Conflict);
        }
        if !self.runtime.recovery_pending() {
            return Err(Error::Unavailable);
        }
        let state = self.recovery_status(doc)?;
        if state.ticket.as_ref() != Some(&request.ticket) {
            return Err(Error::ExpiredEdit);
        }
        self.store
            .check_activation(None)
            .map_err(|_| Error::Uncertain)?;
        if now()? >= end {
            return Err(Error::Unavailable);
        }
        self.runtime.request_retry(doc, &request.ticket, end)?;
        Ok(Reply::Queued { queued: true })
    }
}
