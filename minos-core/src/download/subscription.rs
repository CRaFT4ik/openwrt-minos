//! Source authentication comes only from the pinned client. Operator
//! grants and the independent functional preflight are separate gates.
use super::{
    request::Job, route::Pinned, tls::deadline, Artifact, Client, Controller, Error, Request,
};
use crate::{
    model::Document,
    store::{Store, StoreError},
    subscription::{Approval, Changes, Error as RefreshError, Refresh},
};
use std::time::Duration;
use tokio::time::Instant;

#[derive(Default)]
pub enum Grant<'a> {
    #[default]
    CheckOnly,
    Automatic {
        accepted_insecure: &'a [&'a str],
    },
    Reviewed {
        accepted_insecure: &'a [&'a str],
        allow_rotation: bool,
        allow_random: bool,
        allow_removals: bool,
    },
}
pub struct Review<'a, 's, C> {
    store: &'s mut Store,
    pinned: Pinned<'a, 's, C>,
    refresh: Refresh<'a>,
    until: Instant,
    _artifact: Artifact<'a>,
}
fn map_error(e: RefreshError) -> Error {
    match e {
        RefreshError::Invalid => Error::Invalid,
        RefreshError::Conflict => Error::Conflict,
        RefreshError::Storage => Error::Storage,
        RefreshError::Denied => Error::Denied,
        RefreshError::Preflight => Error::Preflight,
    }
}

impl Client {
    /// Hold the exclusive store lock across exact snapshot admission,
    /// authenticated download, private review and conditional stage.
    pub async fn subscription<'a, 's, C: Controller>(
        &self,
        request: Request<'a>,
        store: &'s mut Store,
        controller: &'s mut C,
        timeout: Duration,
    ) -> Result<Review<'a, 's, C>, Error> {
        let until = deadline(timeout)?;
        let Job::Subscription(subscription) = request.job else {
            return Err(Error::Source);
        };
        let source = request.source;
        store.refresh_next(source).map_err(|e| match e {
            StoreError::Busy | StoreError::Conflict => Error::Conflict,
            _ => Error::Storage,
        })?;
        let mut pinned = Pinned::new(&request, controller)?;
        pinned.check(until)?;
        let artifact = self.fetch_until(request, &mut pinned, until).await?;
        let refresh = store
            .preview_refresh(source, &subscription.id, &artifact.body)
            .map_err(map_error)?;
        pinned.check(until)?;
        Ok(Review {
            store,
            pinned,
            refresh,
            until,
            _artifact: artifact,
        })
    }
}
impl<C: Controller> std::fmt::Debug for Review<'_, '_, C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.changes().fmt(f)
    }
}
impl<C: Controller> Review<'_, '_, C> {
    pub fn changes(&self) -> Changes {
        self.refresh.changes()
    }
    /// Private controller-only review. Do not log or export this graph.
    pub fn candidate(&self) -> &Document {
        self.refresh.candidate()
    }
    /// Consume the exact review. The controller must bind operator grants
    /// to this proposal and make preflight honor the original deadline.
    /// No automatic activation, confirmation or rollback.
    pub fn stage(
        self,
        grant: Grant<'_>,
        preflight: impl FnOnce(&Document, Instant) -> bool,
    ) -> Result<Option<u64>, Error> {
        self.pinned.check(self.until)?;
        let approval = match grant {
            Grant::CheckOnly => Approval::CheckOnly,
            Grant::Automatic { accepted_insecure } => Approval::Automatic {
                source_verified: true,
                accepted_insecure,
            },
            Grant::Reviewed {
                accepted_insecure,
                allow_rotation,
                allow_random,
                allow_removals,
            } => Approval::Reviewed {
                source_verified: true,
                accepted_insecure,
                allow_rotation,
                allow_random,
                allow_removals,
            },
        };
        let mut gate = Ok(());
        let result = self.refresh.stage_checked(
            self.store,
            approval,
            |candidate| preflight(candidate, self.until),
            || {
                gate = self.pinned.check(self.until);
                gate.is_ok()
            },
        );
        gate?;
        result.map_err(map_error)
    }
}
