use super::{
    http::{Decoder, Response},
    request::Job,
    Error, Evidence, Request,
};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, ServerName},
    ClientConfig, ClientConnection, RootCertStore,
};
use std::{
    io::{Read, Write},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{Semaphore, SemaphorePermit},
    time::{timeout_at, Instant},
};

/// Trusted controller adapter. Both futures must be cancellation-safe and
/// nonblocking. Honor the supplied deadline and route lease, including
/// proxy negotiation. Never retry using ambient DNS or another route.
/// Evidence and verified time must reflect the current lease on every call.
#[allow(async_fn_in_trait)]
pub trait Transport {
    fn authorize(&self) -> Result<(), Error> {
        Ok(())
    }
    fn evidence(&self) -> Evidence<'_>;
    fn time_verified(&self) -> bool;
    async fn resolve(&mut self, host: &str, deadline: Instant) -> Result<Vec<IpAddr>, Error>;
    async fn dial(&mut self, target: SocketAddr, deadline: Instant) -> Result<TcpStream, Error>;
}

/// Holds the request, authenticated bytes and admission slot until consumed.
pub struct Artifact<'a> {
    pub(super) request: Request<'a>,
    pub(super) body: Vec<u8>,
    _permit: SemaphorePermit<'static>,
}
impl std::fmt::Debug for Artifact<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Artifact([redacted])")
    }
}
impl Artifact<'_> {
    pub(crate) fn geo_document(&self) -> &crate::model::Document {
        self.request.source
    }
    #[cfg(feature = "isolated-rescue")]
    pub(crate) fn feed_outcome(
        &self,
        index: usize,
        next: Option<u64>,
    ) -> crate::subscription::Report {
        crate::subscription::compare(self.request.source, index, &self.body, next)
    }
    pub(crate) fn geo_bytes(&self) -> &[u8] {
        &self.body
    }
    pub fn len(&self) -> usize {
        self.body.len()
    }
    pub fn is_empty(&self) -> bool {
        self.body.is_empty()
    }
    pub fn revision(&self) -> u64 {
        self.request.source.revision
    }
}

pub struct Client(Arc<ClientConfig>);
const MAX_ROOTS: usize = 2 << 20;
static SLOTS: Semaphore = Semaphore::const_new(2);

pub(crate) fn deadline(timeout: Duration) -> Result<Instant, Error> {
    if timeout.is_zero() || timeout > Duration::from_secs(60) {
        return Err(Error::Timeout);
    }
    Ok(Instant::now() + timeout)
}
impl Client {
    /// Fixed local bundle. Load at controller initialization, outside the
    /// async download path. No URL, environment or per-job override.
    pub fn system() -> Result<Self, Error> {
        use std::os::unix::fs::MetadataExt;
        let f =
            std::fs::File::open("/etc/ssl/certs/ca-certificates.crt").map_err(|_| Error::Trust)?;
        let m = f.metadata().map_err(|_| Error::Trust)?;
        if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(Error::Trust);
        }
        let mut bytes = Vec::new();
        f.take(MAX_ROOTS as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Trust)?;
        Self::roots(&bytes)
    }
    #[cfg(any(test, debug_assertions))]
    pub fn test_roots(pem: &[u8]) -> Result<Self, Error> {
        Self::roots(pem)
    }
    pub(crate) fn roots(pem: &[u8]) -> Result<Self, Error> {
        if pem.len() > MAX_ROOTS {
            return Err(Error::Trust);
        }
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(pem) {
            if roots.len() >= 1024 {
                return Err(Error::Trust);
            }
            roots
                .add(cert.map_err(|_| Error::Trust)?)
                .map_err(|_| Error::Trust)?;
        }
        if roots.is_empty() {
            return Err(Error::Trust);
        }
        let mut config = ClientConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::Trust)?
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.resumption = rustls::client::Resumption::disabled();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self(Arc::new(config)))
    }
    #[cfg(any(test, debug_assertions))]
    pub async fn fetch<'a>(
        &self,
        request: Request<'a>,
        transport: &mut impl Transport,
        timeout: Duration,
    ) -> Result<Artifact<'a>, Error> {
        self.fetch_until(request, transport, deadline(timeout)?)
            .await
    }
    pub(crate) async fn fetch_until<'a>(
        &self,
        request: Request<'a>,
        transport: &mut impl Transport,
        deadline: Instant,
    ) -> Result<Artifact<'a>, Error> {
        let permit = SLOTS.try_acquire().map_err(|_| Error::Busy)?;
        let limit = match request.job {
            Job::Subscription(_) => 4 * 1024usize.pow(2).div_ceil(3) + 2,
            Job::Update(_) => request.update_limit(),
        };
        let mut budget = Budget {
            deadline,
            left: limit + (4 << 20),
            records: 0,
        };
        let body = timeout_at(
            deadline,
            self.transfer(&request, transport, &mut budget, limit),
        )
        .await
        .map_err(|_| Error::Timeout)??;
        budget.check()?;
        Ok(Artifact {
            request,
            body,
            _permit: permit,
        })
    }
    async fn transfer(
        &self,
        request: &Request<'_>,
        transport: &mut impl Transport,
        budget: &mut Budget,
        limit: usize,
    ) -> Result<Vec<u8>, Error> {
        let mut history = vec![request.initial.clone()];
        loop {
            let endpoint = history.last().ok_or(Error::Redirect)?;
            let head = request.head(endpoint)?;
            budget.check()?;
            if !transport.time_verified() {
                return Err(Error::Time);
            }
            transport.authorize()?;
            request.check_lease(&transport.evidence())?;
            let host = &endpoint.origin.host;
            let name = ServerName::try_from(host.clone()).map_err(|_| Error::Url)?;
            let answers = if host.parse::<IpAddr>().is_ok() {
                vec![]
            } else {
                transport.resolve(host, budget.deadline).await?
            };
            budget.check()?;
            transport.authorize()?;
            let target = request.pin(endpoint, transport.evidence(), &answers)?;
            if !transport.time_verified() {
                return Err(Error::Time);
            }
            budget.check()?;
            let mut socket = transport.dial(target, budget.deadline).await?;
            let recheck = || {
                transport.authorize()?;
                if !transport.time_verified() {
                    return Err(Error::Time);
                }
                if request.pin(endpoint, transport.evidence(), &answers)? != target {
                    return Err(Error::Route);
                }
                Ok(())
            };
            budget.check()?;
            recheck()?;
            let mut conn = ClientConnection::new(self.0.clone(), name).map_err(|_| Error::Tls)?;
            conn.set_buffer_limit(Some(32 * 1024));
            let response = exchange(
                &mut conn,
                &mut socket,
                head.as_bytes(),
                budget,
                limit,
                recheck,
            )
            .await?;
            budget.check()?;
            recheck()?;
            match response.location {
                Some(location) => request.follow(&mut history, &location)?,
                None => return Ok(response.body),
            }
        }
    }
}

struct Budget {
    deadline: Instant,
    left: usize,
    records: usize,
}
impl Budget {
    fn check(&self) -> Result<(), Error> {
        if Instant::now() >= self.deadline {
            return Err(Error::Timeout);
        }
        Ok(())
    }
    fn charge(&mut self, n: usize) -> Result<(), Error> {
        self.check()?;
        self.left = self.left.checked_sub(n).ok_or(Error::Limit)?;
        Ok(())
    }
}

// Read one whole TLS record at a time. Never use rustls complete_io or
// give the TLS engine control of the socket. EOF is distinct from a
// truncated header or encrypted payload, even after a valid HTTP body.
async fn record(
    socket: &mut TcpStream,
    buf: &mut [u8],
    budget: &mut Budget,
) -> Result<usize, Error> {
    budget.check()?;
    if socket
        .read(&mut buf[..1])
        .await
        .map_err(|_| Error::Transport)?
        == 0
    {
        return Ok(0);
    }
    budget.records += 1;
    if budget.records > 131072 {
        return Err(Error::Limit);
    }
    budget.charge(5)?;
    socket
        .read_exact(&mut buf[1..5])
        .await
        .map_err(|_| Error::Tls)?;
    let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if len + 5 > buf.len() {
        return Err(Error::Tls);
    }
    budget.charge(len)?;
    socket
        .read_exact(&mut buf[5..5 + len])
        .await
        .map_err(|_| Error::Tls)?;
    Ok(len + 5)
}

async fn exchange(
    conn: &mut ClientConnection,
    socket: &mut TcpStream,
    head: &[u8],
    budget: &mut Budget,
    limit: usize,
    recheck: impl Fn() -> Result<(), Error>,
) -> Result<Response, Error> {
    let mut decoder = Decoder::new(limit);
    let mut input = vec![0; 18432 + 5];
    let mut output = Vec::new();
    let mut sent = false;
    loop {
        budget.check()?;
        if !sent && !conn.is_handshaking() {
            recheck()?;
            conn.writer().write_all(head).map_err(|_| Error::Tls)?;
            sent = true;
        }
        while conn.wants_write() {
            output.clear();
            if conn.write_tls(&mut output).map_err(|_| Error::Tls)? == 0 {
                return Err(Error::Tls);
            }
            budget.charge(output.len())?;
            socket
                .write_all(&output)
                .await
                .map_err(|_| Error::Transport)?;
        }
        let count = record(socket, &mut input, budget).await?;
        if count == 0 {
            if !sent {
                return Err(Error::Tls);
            }
            return decoder.finish();
        }
        let mut encrypted = &input[..count];
        while !encrypted.is_empty() {
            budget.check()?;
            if conn.read_tls(&mut encrypted).map_err(|_| Error::Tls)? == 0 {
                return Err(Error::Tls);
            }
            let state = conn.process_new_packets().map_err(|_| Error::Tls)?;
            let mut left = state.plaintext_bytes_to_read();
            if !sent && left > 0 {
                return Err(Error::Tls);
            }
            let mut plain = [0; 4096];
            while left > 0 {
                let n = left.min(plain.len());
                conn.reader()
                    .read_exact(&mut plain[..n])
                    .map_err(|_| Error::Tls)?;
                decoder.push(&plain[..n])?;
                left -= n;
            }
            if state.peer_has_closed() {
                if !sent || !encrypted.is_empty() {
                    return Err(Error::Tls);
                }
                return decoder.finish();
            }
        }
    }
}
