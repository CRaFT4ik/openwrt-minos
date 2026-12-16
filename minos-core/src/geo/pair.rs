//! Authenticated metadata and paired downloads. No installation authority
//! originates in metadata or in a scheduled check alone.
use super::{release, validate, Error, Release, Result, Summary};
use crate::{
    download::{self, deadline, Artifact, Client, Controller, Pinned, Request},
    model::{Component, Document, Update, UpdateSource},
};
use std::time::Duration;
use tokio::time::Instant;

impl From<download::Error> for Error {
    fn from(value: download::Error) -> Self {
        Self::Download(value)
    }
}

pub enum Check {
    Scheduled,
    Manual,
}

/// Authenticated metadata observation for one component. The review
/// workflow must retain this observation against the original snapshot.
pub struct Checked<'a> {
    source: &'a Document,
    component: Component,
    release: Release,
}
impl Checked<'_> {
    pub fn release(&self) -> &Release {
        &self.release
    }
}
impl std::fmt::Debug for Checked<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.release.fmt(f)
    }
}

#[derive(Default)]
pub enum Grant<'a> {
    #[default]
    CheckOnly,
    /// Trusted controller independently verified that this exact job
    /// is due and keeps that admission live through its Controller lease.
    Automatic,
    /// The operator reviewed this exact component and release.
    Reviewed(&'a Checked<'a>),
}
pub struct Job<'a, C> {
    pub controller: &'a mut C,
    pub grant: Grant<'a>,
}

fn update(source: &Document, component: Component) -> Result<&Update> {
    if !matches!(component, Component::Geoip | Component::Geosite) {
        return Err(Error::Denied);
    }
    source
        .updates
        .iter()
        .find(|u| u.component == component && u.source == UpdateSource::Runetfreedom)
        .ok_or(Error::Denied)
}

fn plan<'a>(source: &'a Document, component: Component) -> Result<Request<'a>> {
    Ok(Request::geo_metadata(
        source,
        component,
        &release::latest(),
        release::METADATA_LIMIT,
    )?)
}
async fn latest<'a>(
    client: &Client,
    request: Request<'a>,
    pin: &mut Pinned<'a, '_, impl Controller>,
    until: Instant,
) -> Result<Release> {
    pin.check(until)?;
    let response = client.fetch_until(request, pin, until).await?;
    let release = release::parse(response.geo_bytes())?;
    pin.check(until)?;
    Ok(release)
}

/// Check one job on its own approved route, without fetching the assets.
pub async fn check<'a>(
    client: &Client,
    source: &'a Document,
    component: Component,
    controller: &mut impl Controller,
    mode: Check,
    timeout: Duration,
) -> Result<Checked<'a>> {
    let until = deadline(timeout)?;
    let job = update(source, component)?;
    if matches!(mode, Check::Scheduled) && !job.schedule.check {
        return Err(Error::Denied);
    }
    let request = plan(source, component)?;
    let mut pin = Pinned::new(&request, controller)?;
    let release = latest(client, request, &mut pin, until).await?;
    Ok(Checked {
        release,
        source,
        component,
    })
}

impl Grant<'_> {
    fn authorize(&self, source: &Document, component: Component) -> Result<()> {
        let schedule = &update(source, component)?.schedule;
        match self {
            Self::Automatic if schedule.check && schedule.automatic => Ok(()),
            Self::Reviewed(c) if c.component == component && std::ptr::eq(source, c.source) => {
                Ok(())
            }
            _ => Err(Error::Denied),
        }
    }
    fn matches(&self, release: &Release) -> Result<()> {
        if matches!(self,Self::Reviewed(c) if &c.release!=release) {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}

struct Routes<'a, 's, I, S> {
    ip: Pinned<'a, 's, I>,
    site: Pinned<'a, 's, S>,
    until: Instant,
}
impl<I: Controller, S: Controller> Routes<'_, '_, I, S> {
    fn check(&self) -> Result<()> {
        self.ip.check(self.until)?;
        self.site.check(self.until)?;
        Ok(())
    }
}

/// Keeps both authenticated original assets, admission slots and pinned
/// controller leases until dropped. Independent tool checks and a final
/// durable comparison with the installed pair are still required.
pub struct Candidate<'a, 's, I, S> {
    routes: Routes<'a, 's, I, S>,
    release: Release,
    summary: Summary,
    ip: Artifact<'a>,
    site: Artifact<'a>,
}
impl<I: Controller, S: Controller> Candidate<'_, '_, I, S> {
    pub fn release(&self) -> &Release {
        &self.release
    }
    pub(super) fn originals(&self) -> (&Document, &[u8], &[u8], Instant) {
        (
            self.ip.geo_document(),
            self.ip.geo_bytes(),
            self.site.geo_bytes(),
            self.routes.until,
        )
    }
    pub fn summary(&self) -> Summary {
        self.summary
    }
    pub fn recheck(&self) -> Result<()> {
        self.routes.check()
    }
}
impl<I, S> std::fmt::Debug for Candidate<'_, '_, I, S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Candidate")
            .field("release", &self.release)
            .field("summary", &self.summary)
            .field("sizes", &[self.ip.len(), self.site.len()])
            .finish()
    }
}

/// The trusted controller supplies two independent admissions (GeoIP,
/// then GeoSite) and the currently installed identity, if any. It owns
/// fresh clock, route, schedule, review and configuration evidence.
/// An identical release returns None without fetching the assets.
pub async fn download<'a, 's, I: Controller, S: Controller>(
    client: &Client,
    source: &'a Document,
    ip: Job<'s, I>,
    site: Job<'s, S>,
    installed: Option<&Release>,
    timeout: Duration,
) -> Result<Option<Candidate<'a, 's, I, S>>> {
    let until = deadline(timeout)?;
    ip.grant.authorize(source, Component::Geoip)?;
    site.grant.authorize(source, Component::Geosite)?;
    let first = plan(source, Component::Geoip)?;
    let second = plan(source, Component::Geosite)?;
    let mut routes = Routes {
        ip: Pinned::new(&first, ip.controller)?,
        site: Pinned::new(&second, site.controller)?,
        until,
    };
    routes.check()?;
    let release = latest(client, first, &mut routes.ip, until).await?;
    ip.grant.matches(&release)?;
    routes.check()?;
    let other = latest(client, second, &mut routes.site, until).await?;
    site.grant.matches(&other)?;
    routes.check()?;
    if release != other {
        return Err(Error::Conflict);
    }
    if !release.newer_than(installed)? {
        return Ok(None);
    }
    let [ip_url, site_url] = release.urls();
    let ip_request = Request::geo_asset(source, Component::Geoip, &ip_url)?;
    let site_request = Request::geo_asset(source, Component::Geosite, &site_url)?;
    routes.check()?;
    let ip = client
        .fetch_until(ip_request, &mut routes.ip, until)
        .await?;
    release.ip.verify(ip.geo_bytes())?;
    routes.check()?;
    let site = client
        .fetch_until(site_request, &mut routes.site, until)
        .await?;
    release.site.verify(site.geo_bytes())?;
    routes.check()?;
    let summary = validate(source, ip.geo_bytes(), site.geo_bytes())?;
    routes.check()?;
    Ok(Some(Candidate {
        routes,
        release,
        summary,
        ip,
        site,
    }))
}
