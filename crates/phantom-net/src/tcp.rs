//! Profile TCP connections: socket options, address selection, and
//! keepalive.
//!
//! Outgoing TCP sockets are opened with a profile's [`TcpSettings`].
//! [`check_host_support`] reports, before any I/O, whether this host can apply
//! its required tuning. Built-in recipes tolerate rejected tuning.

use std::{
    error::Error,
    fmt, io,
    pin::Pin,
    task::{Context, Poll},
    time::{Duration, Instant},
};

#[cfg(any(not(windows), test, feature = "https-records"))]
use std::net::SocketAddr;

use phantom_profile::{
    SocketOptionPolicy, TcpAddressAdvance, TcpAddressSelection, TcpKeepalive, TcpKeepalivePolicy,
    TcpPortRandomization, TcpSettings,
};
use socket2::SockRef;
#[cfg(any(not(windows), test))]
use tokio::net::TcpSocket;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

use crate::{
    SourceBinding,
    host_resolver::{
        HostResolver,
        tcp_addresses::{TcpAddresses, TcpCandidate},
    },
};

pub use backup_connection::{
    AddressFamily, AddressFamilyMemory, AddressFamilySnapshot, SlowerConnection, SlowerProgress,
};
pub(crate) use backup_connection::{SlowerAttempt, SlowerKeepalive};
pub(crate) use keepalive_schedule::TcpKeepaliveControl;

mod address_racing;
mod backup_connection;
mod keepalive_schedule;
mod socket_connect;

/// A TCP connection opened with a profile's [`TcpSettings`].
///
/// With a [`TcpKeepalivePolicy::Schedule`], the HTTP layers report the
/// connection's life to it, and each read and write first brings the
/// socket's keepalive up to date, so a change always precedes the bytes
/// written after it.
pub(crate) struct ProfileTcpStream {
    stream: TcpStream,
    keepalive: Option<TcpKeepaliveControl>,
    #[cfg(windows)]
    receive_window: LoopbackWindow,
}

impl ProfileTcpStream {
    /// A stream without a keepalive schedule.
    #[cfg(test)]
    pub(crate) fn new(stream: TcpStream) -> Self {
        Self::with_keepalive(stream, None)
    }

    fn with_keepalive(stream: TcpStream, keepalive: Option<TcpKeepaliveControl>) -> Self {
        Self {
            stream,
            keepalive,
            #[cfg(windows)]
            receive_window: LoopbackWindow::default(),
        }
    }

    /// Returns the remote address of the connection.
    ///
    /// # Errors
    ///
    /// Returns the operating system's error when the socket has none.
    #[cfg(any(test, feature = "https-records"))]
    pub(crate) fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.stream.peer_addr()
    }

    /// Returns the local address of the connection.
    ///
    /// # Errors
    ///
    /// Returns the operating system's error when the socket has none.
    #[cfg(test)]
    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.stream.local_addr()
    }

    #[cfg(test)]
    pub(crate) fn tcp_stream(&self) -> &TcpStream {
        &self.stream
    }

    /// The bare stream, without a keepalive schedule. A connection that
    /// carries no HTTP, such as a SOCKS5 UDP association's control
    /// connection, takes it before any I/O, so no keepalive is set on it;
    /// otherwise its keepalive stays as last applied.
    pub(crate) fn into_tcp_stream(self) -> TcpStream {
        self.stream
    }

    fn apply_keepalive(&mut self, context: &Context<'_>) -> io::Result<()> {
        if let Some(keepalive) = &self.keepalive
            && keepalive.apply(&self.stream, context.waker())?
                == keepalive_schedule::KeepalivePhase::Disabled
        {
            self.keepalive = None;
        }
        Ok(())
    }
}

impl AsyncRead for ProfileTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.apply_keepalive(context)?;
        #[cfg(windows)]
        let before = buffer.filled().len();
        let result = Pin::new(&mut this.stream).poll_read(context, buffer);
        #[cfg(windows)]
        this.receive_window
            .observe(&this.stream, buffer.filled().len() - before);
        result
    }
}

// Winsock can stall for a timer tick at a full receive window on bulk local
// transfers. Leave the handshake, remote peers and small connections alone.
#[cfg(windows)]
#[derive(Default)]
struct LoopbackWindow {
    received: usize,
    threshold: usize,
}

#[cfg(windows)]
impl LoopbackWindow {
    fn observe(&mut self, stream: &TcpStream, bytes: usize) {
        const FIRST: usize = 128 * 1024;
        // Leave headroom below the 16 MiB window where local stalls returned.
        const MAX_WINDOW: usize = 12 * 1024 * 1024;
        if self.threshold == usize::MAX || bytes == 0 {
            return;
        }
        self.received = self.received.saturating_add(bytes);
        if self.received < self.threshold.max(FIRST) {
            return;
        }
        if self.threshold == 0 && !stream.peer_addr().is_ok_and(|addr| addr.ip().is_loopback()) {
            self.threshold = usize::MAX;
            return;
        }
        let target = (self.received.min(MAX_WINDOW).next_power_of_two() * 4).min(MAX_WINDOW);
        self.threshold = if target == MAX_WINDOW {
            usize::MAX
        } else {
            target / 2
        };
        let socket = SockRef::from(stream);
        if let Err(error) = socket.recv_buffer_size().and_then(|size| {
            if size < target {
                socket.set_recv_buffer_size(target)
            } else {
                Ok(())
            }
        }) {
            tracing::debug!(%error, "could not tune loopback receive window");
            self.threshold = usize::MAX;
        }
    }
}

impl AsyncWrite for ProfileTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.apply_keepalive(context)?;
        let result = Pin::new(&mut this.stream).poll_write(context, buffer);
        #[cfg(windows)]
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            this.receive_window.received = 0;
        }
        result
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.apply_keepalive(context)?;
        let result = Pin::new(&mut this.stream).poll_write_vectored(context, buffers);
        #[cfg(windows)]
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            this.receive_window.received = 0;
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(context)
    }
}

/// A byte stream that may run over a [`ProfileTcpStream`], whose keepalive
/// schedule the HTTP layers on top of it then report to.
pub(crate) trait TcpKeepaliveSource {
    /// The schedule's control, when the TCP connection underneath has one.
    fn tcp_keepalive(&self) -> Option<TcpKeepaliveControl>;
}

impl TcpKeepaliveSource for ProfileTcpStream {
    fn tcp_keepalive(&self) -> Option<TcpKeepaliveControl> {
        self.keepalive.clone()
    }
}

impl crate::connection_diagnostics::ConnectionMetadataSource for ProfileTcpStream {
    fn connection_metadata(&self) -> crate::connection_diagnostics::ConnectionMetadata {
        crate::connection_diagnostics::ConnectionMetadata {
            scope: crate::ConnectionEndpointScope::TcpSocket,
            local: self.stream.local_addr().ok(),
            peer: self.stream.peer_addr().ok(),
            layers_known: true,
            ..Default::default()
        }
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsSocket for ProfileTcpStream {
    fn as_socket(&self) -> std::os::windows::io::BorrowedSocket<'_> {
        self.stream.as_socket()
    }
}

#[cfg(unix)]
impl std::os::fd::AsFd for ProfileTcpStream {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.stream.as_fd()
    }
}

impl fmt::Debug for ProfileTcpStream {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProfileTcpStream")
            .field("stream", &self.stream)
            .field("keepalive_schedule", &self.keepalive.is_some())
            .finish()
    }
}

/// Resolves `host`, through `resolver` when there is one, and connects to one
/// of its addresses.
///
/// Each attempt opens a fresh socket, applies `settings` when there are any,
/// and binds it as `source` says before connecting, as a browser applies its
/// options, so they already cover the TLS handshake. The addresses are tried
/// as [`TcpSettings::address_selection`] says; if every attempt fails, the
/// most recent failure is returned. A source binding with an address for
/// only one family skips the addresses of the other; see [`SourceBinding`].
///
/// For a [`TcpAddressSelection::Backup`], `family` is the origin's address
/// family, which the connection uses and updates, and the slower attempt
/// comes back when the backup started and that attempt is still connecting.
/// Without `family` the slower attempt is closed.
pub(crate) async fn connect_keeping_slower(
    host: &str,
    port: u16,
    settings: Option<TcpSettings>,
    source: Option<&SourceBinding>,
    resolver: Option<&HostResolver>,
    family: Option<&AddressFamilyMemory>,
) -> io::Result<(ProfileTcpStream, Option<SlowerAttempt>)> {
    check_settings(settings.as_ref(), source)?;
    let started = Instant::now();
    let addresses = crate::host_resolver::resolve_tcp(resolver, host, port)
        .await?
        .with_destination_policy(resolver.and_then(HostResolver::destination_policy));
    connect_resolved_keeping_slower(addresses, settings, source, started, family).await
}

/// Connects as [`connect_keeping_slower`] does without a family, closing any
/// slower attempt.
#[cfg(test)]
pub(crate) async fn connect(
    host: &str,
    port: u16,
    settings: Option<TcpSettings>,
    source: Option<&SourceBinding>,
    resolver: Option<&HostResolver>,
) -> io::Result<ProfileTcpStream> {
    connect_keeping_slower(host, port, settings, source, resolver, None)
        .await
        .map(|(stream, _)| stream)
}

pub(crate) fn check_settings(
    settings: Option<&TcpSettings>,
    source: Option<&SourceBinding>,
) -> io::Result<()> {
    if let Some(source) = source {
        source
            .validate()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    }
    let Some(settings) = settings else {
        return Ok(());
    };
    settings
        .validate()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    // A client built through the facade has already passed this check; a
    // connector used directly still must not drop an option silently.
    check_host_support(settings).map_err(|error| io::Error::new(io::ErrorKind::Unsupported, error))
}

/// Connects to one of `addresses`, already resolved, as
/// [`connect_keeping_slower`] does without a family, closing any slower
/// attempt.
///
/// `started` is when the host lookup began; a keepalive schedule takes its
/// probe interval from the time since then.
#[cfg(test)]
pub(crate) async fn connect_resolved(
    addresses: Vec<SocketAddr>,
    settings: Option<TcpSettings>,
    source: Option<&SourceBinding>,
    started: Instant,
) -> io::Result<ProfileTcpStream> {
    connect_resolved_keeping_slower(addresses, settings, source, started, None)
        .await
        .map(|(stream, _)| stream)
}

/// Connects to one of `addresses`, already resolved, as
/// [`connect_keeping_slower`] does.
///
/// `started` is when the host lookup began; a keepalive schedule takes its
/// probe interval from the time since then.
pub(crate) async fn connect_resolved_keeping_slower(
    addresses: impl Into<TcpAddresses>,
    settings: Option<TcpSettings>,
    source: Option<&SourceBinding>,
    started: Instant,
    family: Option<&AddressFamilyMemory>,
) -> io::Result<(ProfileTcpStream, Option<SlowerAttempt>)> {
    check_settings(settings.as_ref(), source)?;
    // A schedule that could never switch would silently keep short-lived
    // keepalive; once the deadline service runs, it stays available.
    if settings
        .is_some_and(|settings| matches!(settings.keepalive, TcpKeepalivePolicy::Schedule(_)))
        && !crate::shutdown_timer::is_available()
    {
        return Err(io::Error::other(
            "could not start the keepalive schedule's timer",
        ));
    }
    let addresses = match source {
        Some(source) => addresses.into().with_source(Some(source))?,
        None => addresses.into(),
    };
    let selection = settings.map_or_else(TcpAddressSelection::default, |settings| {
        settings.address_selection
    });
    let dial = |candidate| connect_candidate_within(candidate, settings, source, None);
    let schedule = match settings.map(|settings| settings.keepalive) {
        Some(TcpKeepalivePolicy::Schedule(schedule)) => Some(schedule),
        Some(TcpKeepalivePolicy::Unchanged | TcpKeepalivePolicy::Fixed(_)) | None => None,
        Some(_) => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                UnsupportedTcpSettings::unknown_policy("keepalive"),
            ));
        }
    };
    let (stream, attempt_started, slower) = match selection {
        TcpAddressSelection::Sequential(advance) => (
            connect_candidates_sequentially(addresses, advance, dial).await?,
            started,
            None,
        ),
        TcpAddressSelection::Racing(racing) => {
            let fallback = deadline(racing.fallback_delay)?;
            let stream = address_racing::race_candidates(addresses, fallback, dial).await?;
            (stream, started, None)
        }
        TcpAddressSelection::Backup(backup) => {
            let delay = deadline(backup.delay)?;
            let plan = backup_connection::Plan {
                family: family.and_then(AddressFamilyMemory::family),
                known_family_backup_timeout: backup.known_family_backup_timeout,
            };
            // The slower attempt outlives this call, so its dials own what
            // they use.
            let source = source.cloned();
            let dial = move |address, timeout| {
                let source = source.clone();
                async move {
                    connect_candidate_within(address, settings, source.as_ref(), timeout).await
                }
            };
            let won = backup_connection::connect_candidates(addresses, plan, delay, dial, started)
                .await?;
            let connected = won.connected;
            let slower = family.and_then(|memory| {
                memory.record_connection(&connected.address, connected.switched_family);
                won.slower.map(|slower| {
                    SlowerAttempt::new(
                        slower,
                        memory.clone(),
                        schedule,
                        settings.map_or(SocketOptionPolicy::Required, |settings| {
                            settings.option_policy
                        }),
                    )
                })
            });
            (connected.stream, connected.started, slower)
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                UnsupportedTcpSettings::unknown_policy("address_selection"),
            ));
        }
    };
    let keepalive = schedule.map(|schedule| {
        TcpKeepaliveControl::opened(schedule, attempt_started.elapsed()).with_option_policy(
            settings.map_or(SocketOptionPolicy::Required, |settings| {
                settings.option_policy
            }),
        )
    });
    Ok((ProfileTcpStream::with_keepalive(stream, keepalive), slower))
}

/// Physical proxy addresses are sequential inside one complete SOCKS attempt.
/// Only an actual socket-connect failure consumes the proxy DNS witness.
#[derive(Debug)]
pub(crate) enum SocksProxyConnectError {
    BeforeConnect(io::Error),
    Connect(io::Error),
}

pub(crate) async fn connect_socks_proxy_sequential(
    host: &str,
    port: u16,
    dialer: crate::direct::Dialer<'_>,
    started: Instant,
    feedback_policy: phantom_profile::SocksProxyDnsFeedback,
) -> Result<ProfileTcpStream, SocksProxyConnectError> {
    use SocksProxyConnectError::{BeforeConnect, Connect};
    check_settings(dialer.tcp.as_ref(), dialer.source).map_err(BeforeConnect)?;
    let report_continuation = match feedback_policy {
        phantom_profile::SocksProxyDnsFeedback::AllConnectFailures => true,
        phantom_profile::SocksProxyDnsFeedback::InitialConnectFailures => false,
        _ => {
            return Err(BeforeConnect(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported SOCKS proxy DNS feedback policy",
            )));
        }
    };
    if dialer
        .tcp
        .is_some_and(|s| matches!(s.keepalive, TcpKeepalivePolicy::Schedule(_)))
        && !crate::shutdown_timer::is_available()
    {
        return Err(BeforeConnect(io::Error::other(
            "could not start the keepalive schedule's timer",
        )));
    }
    let addresses = crate::host_resolver::resolve_tcp(dialer.resolver, host, port)
        .await
        .map_err(BeforeConnect)?
        .with_source(dialer.source)
        .map_err(BeforeConnect)?;
    // Keep preparation separate: a bind/options error may have the same
    // error kind as a refused connect, but cannot leave a sibling alive.
    let mut cursor = addresses.cursor();
    let mut last = None;
    let stream = loop {
        let Some(candidate) = cursor.next() else {
            return Err(last.map_or_else(|| BeforeConnect(no_addresses()), Connect));
        };
        let address = candidate.address();
        let socket =
            socket_connect::prepare(address, dialer.tcp, dialer.source).map_err(BeforeConnect)?;
        match crate::request_diagnostics::PhaseObservation::run(
            crate::RequestTimingPhase::TcpConnect,
            None,
            socket_connect::connect(socket, address, dialer.tcp, dialer.source),
        )
        .await
        {
            Ok(stream) => break stream,
            Err(failure) => {
                let (connect, report) = match failure {
                    socket_connect::Failure::Initial(error) => (error, true),
                    socket_connect::Failure::Continuation(error) => (error, report_continuation),
                    socket_connect::Failure::Local(error) => return Err(BeforeConnect(error)),
                };
                if report && let Err(feedback) = candidate.failed_connect() {
                    return Err(Connect(io::Error::other(ConnectFeedbackError {
                        connect,
                        feedback,
                    })));
                }
                if !is_refusal_or_timeout(&connect) {
                    return Err(Connect(connect));
                }
                last = Some(connect);
            }
        }
    };
    let keepalive = match dialer.tcp.map(|s| s.keepalive) {
        Some(TcpKeepalivePolicy::Schedule(schedule)) => Some(
            TcpKeepaliveControl::opened_idle(schedule, started.elapsed()).with_option_policy(
                dialer.tcp.map_or(SocketOptionPolicy::Required, |settings| {
                    settings.option_policy
                }),
            ),
        ),
        _ => None,
    };
    Ok(ProfileTcpStream::with_keepalive(stream, keepalive))
}

/// Tries `addresses` one at a time in resolver order, moving on after the
/// failures `advance` names and returning any other failure at once.
#[cfg(test)]
async fn connect_sequentially<Dial, Attempt, Stream>(
    addresses: Vec<SocketAddr>,
    advance: TcpAddressAdvance,
    mut dial: Dial,
) -> io::Result<Stream>
where
    Dial: FnMut(SocketAddr) -> Attempt,
    Attempt: std::future::Future<Output = io::Result<Stream>>,
{
    connect_candidates_sequentially(addresses.into(), advance, move |candidate| {
        dial(candidate.address())
    })
    .await
}

async fn connect_candidates_sequentially<Dial, Attempt, Stream>(
    addresses: TcpAddresses,
    advance: TcpAddressAdvance,
    mut dial: Dial,
) -> io::Result<Stream>
where
    Dial: FnMut(TcpCandidate) -> Attempt,
    Attempt: std::future::Future<Output = io::Result<Stream>>,
{
    let stop_on_other_failure = match advance {
        TcpAddressAdvance::AfterAnyFailure => false,
        TcpAddressAdvance::AfterRefusalOrTimeout => true,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                UnsupportedTcpSettings::unknown_policy("address_selection.advance"),
            ));
        }
    };
    let admission = addresses.admission();
    let mut last_error = None;
    let mut addresses = addresses.cursor();
    while let Some(address) = addresses.next() {
        match dial(address).await {
            Ok(stream) => return Ok(stream),
            Err(error) => {
                if is_feedback_resource_error(&error)
                    || (stop_on_other_failure && !is_refusal_or_timeout(&error))
                {
                    return Err(error);
                }
                last_error = Some(error);
            }
        }
    }
    Err(last_error.unwrap_or_else(|| no_addresses_or_denied(admission.as_deref())))
}

/// Whether Firefox tries the next address after this failure: a refused
/// connect, which it also reports for an unreachable network or host, an
/// unavailable address, and a denied connect, or a timeout
/// (`netwerk/base/nsSocketTransport2.cpp:169-200` at tag
/// `FIREFOX_157_0_RELEASE`).
pub(crate) fn is_refusal_or_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::PermissionDenied
            | io::ErrorKind::TimedOut
    )
}

/// A delay from the deadline service.
pub(crate) fn deadline(delay: Duration) -> io::Result<impl std::future::Future<Output = ()>> {
    let deadline = crate::shutdown_timer::after(delay)
        .map_err(|_| io::Error::other("could not schedule the connection fallback timer"))?;
    // The deadline service never drops a pending deadline, so a receive
    // error cannot occur; treating one as expiry still keeps the second
    // attempt from being lost.
    Ok(async {
        let _ = deadline.await;
    })
}

fn no_addresses_or_denied(
    admission: Option<&crate::destination_policy::DestinationAdmission>,
) -> io::Error {
    if admission.is_some_and(|admission| admission.denied()) {
        return crate::DestinationDenied::io();
    }
    no_addresses()
}

fn no_addresses() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "could not resolve to any addresses",
    )
}

/// Runs `connect`, failing with [`io::ErrorKind::TimedOut`] once `timeout`
/// passes, which moves a backup attempt to its next address.
#[cfg(test)]
async fn within_connect_timeout<T>(
    timeout: Option<Duration>,
    connect: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<T> {
    let Some(timeout) = timeout else {
        return connect.await;
    };
    let expired = deadline(timeout)?;
    tokio::select! {
        biased;
        result = connect => result,
        () = expired => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "the backup connect timed out",
        )),
    }
}

#[derive(Debug)]
struct ConnectFeedbackError {
    connect: io::Error,
    feedback: io::Error,
}
impl fmt::Display for ConnectFeedbackError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}; could not retain address failure: {}",
            self.connect, self.feedback
        )
    }
}
fn is_feedback_resource_error(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|source| source.is::<ConnectFeedbackError>())
}

impl Error for ConnectFeedbackError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.feedback)
    }
}

/// Setup failures precede the dial and must not poison a DNS record.
#[cfg(any(not(windows), test))]
fn prepare_socket(
    address: SocketAddr,
    settings: Option<TcpSettings>,
    source: Option<&SourceBinding>,
) -> io::Result<TcpSocket> {
    if let Some(settings) = settings {
        check_policy_support(&settings)
            .map_err(|error| io::Error::new(io::ErrorKind::Unsupported, error))?;
    }
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    if let Some(settings) = settings {
        apply_options(&SockRef::from(&socket), settings)?;
    }
    if let Some(source) = source {
        source.bind_tcp(&socket, address)?;
    }
    Ok(socket)
}

#[cfg(test)]
async fn connect_address(
    address: SocketAddr,
    settings: Option<TcpSettings>,
    source: Option<&SourceBinding>,
) -> io::Result<TcpStream> {
    prepare_socket(address, settings, source)?
        .connect(address)
        .await
}

async fn connect_candidate_within(
    candidate: TcpCandidate,
    settings: Option<TcpSettings>,
    source: Option<&SourceBinding>,
    timeout: Option<Duration>,
) -> io::Result<TcpStream> {
    let address = candidate.address();
    let expired = timeout.map(deadline).transpose()?;
    #[cfg(not(windows))]
    let socket = prepare_socket(address, settings, source)?;
    #[cfg(windows)]
    let socket = socket_connect::prepare(address, settings, source)?;
    let mut diagnostic = crate::request_diagnostics::PhaseObservation::begin(
        crate::RequestTimingPhase::TcpConnect,
        None,
    );
    #[cfg(not(windows))]
    let connect = socket.connect(address);
    #[cfg(windows)]
    let connect = socket_connect::connect(socket, address, settings, source);
    let result = match expired {
        None => connect.await,
        Some(expired) => {
            tokio::select! {
                biased;
                result = connect => result,
                () = expired => {
                    let error = io::Error::new(io::ErrorKind::TimedOut, "the backup connect timed out");
                    #[cfg(windows)]
                    let error = socket_connect::Failure::Continuation(error);
                    Err(error)
                },
            }
        }
    };
    diagnostic.result(&result);
    match result {
        Ok(stream) => Ok(stream),
        #[cfg(windows)]
        Err(failure) => Err(candidate_connect_failure(candidate, failure)),
        #[cfg(not(windows))]
        Err(connect) => match candidate.failed_connect() {
            Ok(()) => Err(connect),
            Err(feedback) => Err(io::Error::other(ConnectFeedbackError { connect, feedback })),
        },
    }
}

#[cfg(windows)]
fn candidate_connect_failure(
    candidate: TcpCandidate,
    failure: socket_connect::Failure,
) -> io::Error {
    let connect = match failure {
        socket_connect::Failure::Local(error) => return error,
        socket_connect::Failure::Initial(error) | socket_connect::Failure::Continuation(error) => {
            error
        }
    };
    match candidate.failed_connect() {
        Ok(()) => connect,
        Err(feedback) => io::Error::other(ConnectFeedbackError { connect, feedback }),
    }
}

/// Applies tuning before connect, following the profile's rejection policy.
/// A scheduled keepalive starts after connect. Port randomization must precede
/// source binding on Windows.
fn apply_options(socket: &SockRef<'_>, settings: TcpSettings) -> io::Result<()> {
    let apply =
        |option, result| crate::socket_options::apply(settings.option_policy, option, result);
    let fixed_keepalive = match settings.keepalive {
        TcpKeepalivePolicy::Fixed(keepalive) => Some(keepalive),
        TcpKeepalivePolicy::Unchanged | TcpKeepalivePolicy::Schedule(_) => None,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                UnsupportedTcpSettings::unknown_policy("keepalive"),
            ));
        }
    };
    if settings.nodelay {
        apply(
            "TCP_NODELAY",
            socket
                .set_tcp_nodelay(true)
                .map_err(|error| option_error("TCP_NODELAY", error)),
        )?;
    }
    if let Some(size) = settings.send_buffer_size {
        let size = usize::try_from(size.get())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        apply(
            "SO_SNDBUF",
            socket
                .set_send_buffer_size(size)
                .map_err(|error| option_error("SO_SNDBUF", error)),
        )?;
    }
    if let Some(keepalive) = fixed_keepalive {
        let result = keepalive_parameters(keepalive)
            .and_then(|parameters| socket.set_tcp_keepalive(&parameters));
        apply(
            "TCP keepalive",
            result.map_err(|error| option_error("TCP keepalive", error)),
        )?;
    }
    if let Some(randomization) = settings.port_randomization {
        apply("SO_RANDOMIZE_PORT", randomize_port(socket, randomization))?;
    }
    Ok(())
}

/// Sets `SO_RANDOMIZE_PORT` when this Windows is at least
/// `randomization.minimum_windows_build`.
#[cfg(windows)]
fn randomize_port(socket: &socket2::Socket, randomization: TcpPortRandomization) -> io::Result<()> {
    use std::os::windows::io::AsSocket;

    if !host_reaches_build(randomization.minimum_windows_build)? {
        return Ok(());
    }
    crate::socket_ffi::port_randomization::enable(socket.as_socket())
        .map_err(|error| option_error("SO_RANDOMIZE_PORT", error))
}

/// Only Windows has `SO_RANDOMIZE_PORT`; see [`TcpPortRandomization`].
#[cfg(not(windows))]
fn randomize_port(
    _socket: &socket2::Socket,
    _randomization: TcpPortRandomization,
) -> io::Result<()> {
    Ok(())
}

/// Whether the running Windows is version 10.0 at `minimum_build` or later,
/// or a later major version. The version is read once.
#[cfg(windows)]
fn host_reaches_build(minimum_build: u32) -> io::Result<bool> {
    use crate::socket_ffi::port_randomization::{WindowsVersion, windows_version};

    static HOST: std::sync::OnceLock<Option<WindowsVersion>> = std::sync::OnceLock::new();
    let version = HOST.get_or_init(windows_version).ok_or_else(|| {
        option_error(
            "SO_RANDOMIZE_PORT",
            io::Error::other("could not read the Windows version"),
        )
    })?;
    Ok(reaches_build(version.major, version.build, minimum_build))
}

#[cfg(any(windows, test))]
fn reaches_build(major: u32, build: u32, minimum_build: u32) -> bool {
    major > 10 || (major == 10 && build >= minimum_build)
}

/// Builds socket2 keepalive parameters for settings that
/// [`check_host_support`] accepted, so every requested value is applied.
fn keepalive_parameters(keepalive: TcpKeepalive) -> io::Result<socket2::TcpKeepalive> {
    let parameters = socket2::TcpKeepalive::new().with_time(keepalive.idle);
    match keepalive.interval {
        Some(interval) => with_interval(parameters, interval),
        None => Ok(parameters),
    }
}

// The targets of socket2 0.6.5's `TcpKeepalive::with_interval`, less Cygwin,
// a tier 3 target that Phantom does not build or test; an interval there is
// rejected by `check_host_support` instead of being applied unverified.
#[cfg(any(
    target_os = "android",
    target_os = "dragonfly",
    target_os = "emscripten",
    target_os = "freebsd",
    target_os = "fuchsia",
    target_os = "illumos",
    target_os = "ios",
    target_os = "visionos",
    target_os = "linux",
    target_os = "macos",
    target_os = "netbsd",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "windows",
    target_os = "nuttx",
    all(target_os = "wasi", not(target_env = "p1")),
))]
fn with_interval(
    parameters: socket2::TcpKeepalive,
    interval: std::time::Duration,
) -> io::Result<socket2::TcpKeepalive> {
    Ok(parameters.with_interval(interval))
}

#[cfg(not(any(
    target_os = "android",
    target_os = "dragonfly",
    target_os = "emscripten",
    target_os = "freebsd",
    target_os = "fuchsia",
    target_os = "illumos",
    target_os = "ios",
    target_os = "visionos",
    target_os = "linux",
    target_os = "macos",
    target_os = "netbsd",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "windows",
    target_os = "nuttx",
    all(target_os = "wasi", not(target_env = "p1")),
)))]
fn with_interval(
    _parameters: socket2::TcpKeepalive,
    _interval: std::time::Duration,
) -> io::Result<socket2::TcpKeepalive> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        UNSUPPORTED_INTERVAL,
    ))
}

// The targets of socket2 0.6.5's `TcpKeepalive::with_retries`, less Cygwin,
// a tier 3 target that Phantom does not build or test; a probe count there is
// rejected by `check_host_support` instead of being applied unverified.
#[cfg(any(
    target_os = "android",
    target_os = "dragonfly",
    target_os = "emscripten",
    target_os = "freebsd",
    target_os = "fuchsia",
    target_os = "illumos",
    target_os = "ios",
    target_os = "visionos",
    target_os = "linux",
    target_os = "macos",
    target_os = "netbsd",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "windows",
    target_os = "nuttx",
    all(target_os = "wasi", not(target_env = "p1")),
))]
fn with_probe_count(
    parameters: socket2::TcpKeepalive,
    count: u32,
) -> io::Result<socket2::TcpKeepalive> {
    Ok(parameters.with_retries(count))
}

#[cfg(not(any(
    target_os = "android",
    target_os = "dragonfly",
    target_os = "emscripten",
    target_os = "freebsd",
    target_os = "fuchsia",
    target_os = "illumos",
    target_os = "ios",
    target_os = "visionos",
    target_os = "linux",
    target_os = "macos",
    target_os = "netbsd",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "windows",
    target_os = "nuttx",
    all(target_os = "wasi", not(target_env = "p1")),
)))]
fn with_probe_count(
    _parameters: socket2::TcpKeepalive,
    _count: u32,
) -> io::Result<socket2::TcpKeepalive> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        UNSUPPORTED_PROBE_COUNT,
    ))
}

/// Which keepalive values the host's socket API can apply.
#[derive(Clone, Copy, Debug)]
struct KeepaliveSupport {
    /// socket2 0.6.5 sets no idle time on OpenBSD, Haiku, or Vita (its
    /// `sys::unix::set_tcp_keepalive`), so a requested one would be dropped.
    idle: bool,
    /// The targets of socket2 0.6.5's `TcpKeepalive::with_interval`, less
    /// Cygwin (see `with_interval`).
    interval: bool,
    /// The targets of socket2 0.6.5's `TcpKeepalive::with_retries`, less Cygwin.
    probe_count: bool,
    /// Windows applies both values through `SIO_KEEPALIVE_VALS`, where an
    /// unset interval becomes zero milliseconds rather than a system default.
    interval_required: bool,
}

const HOST_KEEPALIVE: KeepaliveSupport = KeepaliveSupport {
    idle: !cfg!(any(
        target_os = "openbsd",
        target_os = "haiku",
        target_os = "vita"
    )),
    interval: cfg!(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "emscripten",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "illumos",
        target_os = "ios",
        target_os = "visionos",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "windows",
        target_os = "nuttx",
        all(target_os = "wasi", not(target_env = "p1")),
    )),
    probe_count: cfg!(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "emscripten",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "illumos",
        target_os = "ios",
        target_os = "visionos",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "windows",
        target_os = "nuttx",
        all(target_os = "wasi", not(target_env = "p1")),
    )),
    interval_required: cfg!(windows),
};

const UNSUPPORTED_INTERVAL: &str = "this platform cannot set a TCP keepalive interval";
const UNSUPPORTED_PROBE_COUNT: &str = "this platform cannot set a TCP keepalive probe count";

/// Checks that this host can apply `settings` exactly, without I/O.
///
/// Settings that pass [`TcpSettings::validate`] can still be impossible on a
/// particular operating system. Required tuning is rejected here rather than
/// applied partially. Best-effort tuning may proceed without those options.
///
/// # Errors
///
/// Returns [`UnsupportedTcpSettings`] when this platform cannot set a required
/// keepalive idle time, interval, or probe count. It also rejects
/// an unset interval on Windows, and unknown keepalive, address-selection,
/// and address-advance policies.
pub fn check_host_support(settings: &TcpSettings) -> Result<(), UnsupportedTcpSettings> {
    check_policy_support(settings)?;
    match settings.option_policy {
        SocketOptionPolicy::Required => check_keepalive_support(settings, HOST_KEEPALIVE),
        SocketOptionPolicy::BestEffort => Ok(()),
    }
}

fn check_policy_support(settings: &TcpSettings) -> Result<(), UnsupportedTcpSettings> {
    match settings.keepalive {
        TcpKeepalivePolicy::Unchanged
        | TcpKeepalivePolicy::Fixed(_)
        | TcpKeepalivePolicy::Schedule(_) => {}
        _ => return Err(UnsupportedTcpSettings::unknown_policy("keepalive")),
    }
    match settings.address_selection {
        TcpAddressSelection::Sequential(advance) => match advance {
            TcpAddressAdvance::AfterAnyFailure | TcpAddressAdvance::AfterRefusalOrTimeout => {}
            _ => {
                return Err(UnsupportedTcpSettings::unknown_policy(
                    "address_selection.advance",
                ));
            }
        },
        TcpAddressSelection::Racing(_) | TcpAddressSelection::Backup(_) => {}
        _ => return Err(UnsupportedTcpSettings::unknown_policy("address_selection")),
    }
    Ok(())
}

fn check_keepalive_support(
    settings: &TcpSettings,
    support: KeepaliveSupport,
) -> Result<(), UnsupportedTcpSettings> {
    let keepalive = match settings.keepalive {
        TcpKeepalivePolicy::Unchanged => return Ok(()),
        TcpKeepalivePolicy::Fixed(keepalive) => keepalive,
        TcpKeepalivePolicy::Schedule(schedule) => {
            if !support.idle {
                return Err(UnsupportedTcpSettings {
                    field: "keepalive.short_lived_idle",
                    message: "this platform cannot set a TCP keepalive idle time",
                });
            }
            if schedule.set_interval && !support.interval {
                return Err(UnsupportedTcpSettings {
                    field: "keepalive.set_interval",
                    message: UNSUPPORTED_INTERVAL,
                });
            }
            if !schedule.set_interval && support.interval_required {
                return Err(UnsupportedTcpSettings {
                    field: "keepalive.set_interval",
                    message: "Windows requires a TCP keepalive interval with the idle time",
                });
            }
            if schedule.set_probe_count && !support.probe_count {
                return Err(UnsupportedTcpSettings {
                    field: "keepalive.set_probe_count",
                    message: UNSUPPORTED_PROBE_COUNT,
                });
            }
            return Ok(());
        }
        _ => return Err(UnsupportedTcpSettings::unknown_policy("keepalive")),
    };
    if !support.idle {
        return Err(UnsupportedTcpSettings {
            field: "keepalive.idle",
            message: "this platform cannot set a TCP keepalive idle time",
        });
    }
    match keepalive.interval {
        Some(_) if !support.interval => Err(UnsupportedTcpSettings {
            field: "keepalive.interval",
            message: UNSUPPORTED_INTERVAL,
        }),
        None if support.interval_required => Err(UnsupportedTcpSettings {
            field: "keepalive.interval",
            message: "Windows requires a TCP keepalive interval with the idle time",
        }),
        _ => Ok(()),
    }
}

/// Error returned when this host cannot apply profile TCP settings as written.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnsupportedTcpSettings {
    field: &'static str,
    message: &'static str,
}

impl UnsupportedTcpSettings {
    fn unknown_policy(field: &'static str) -> Self {
        Self {
            field,
            message: "the configured policy is not implemented",
        }
    }

    /// Returns the setting's field name.
    #[must_use]
    pub fn field(&self) -> &'static str {
        self.field
    }
}

impl fmt::Display for UnsupportedTcpSettings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "unsupported TCP {} on this host: {}",
            self.field, self.message
        )
    }
}

impl Error for UnsupportedTcpSettings {}

fn option_error(option: &'static str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), SocketOptionError { option, error })
}

#[derive(Debug)]
struct SocketOptionError {
    option: &'static str,
    error: io::Error,
}

impl fmt::Display for SocketOptionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "failed to set the profile's {} socket option: {}",
            self.option, self.error
        )
    }
}

impl Error for SocketOptionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        // io::Error::source skips its custom payload.
        match self.error.get_ref() {
            Some(inner) => Some(inner),
            None => Some(&self.error),
        }
    }
}

/// Socket options read back from each connected stream on the test thread.
#[cfg(test)]
pub(crate) mod observed {
    use std::cell::RefCell;

    use socket2::SockRef;
    use tokio::net::TcpStream;

    /// Options of one connected client socket, read back from the OS.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) struct ObservedSocket {
        pub(crate) nodelay: bool,
        pub(crate) keepalive: bool,
        /// `SO_RANDOMIZE_PORT`, always `false` off Windows.
        pub(crate) random_port: bool,
    }

    thread_local! {
        static SOCKETS: RefCell<Vec<ObservedSocket>> = const { RefCell::new(Vec::new()) };
    }

    pub(crate) fn record(stream: &TcpStream) {
        let socket = SockRef::from(stream);
        let observed = ObservedSocket {
            nodelay: socket.tcp_nodelay().unwrap_or(false),
            keepalive: socket.keepalive().unwrap_or(false),
            random_port: random_port(stream),
        };
        SOCKETS.with(|sockets| sockets.borrow_mut().push(observed));
    }

    #[cfg(windows)]
    fn random_port(stream: &TcpStream) -> bool {
        use std::os::windows::io::AsSocket;

        crate::socket_ffi::port_randomization::is_enabled(stream.as_socket()).unwrap_or(false)
    }

    #[cfg(not(windows))]
    fn random_port(_stream: &TcpStream) -> bool {
        false
    }

    /// Returns and clears the sockets connected on this thread.
    pub(crate) fn take() -> Vec<ObservedSocket> {
        SOCKETS.with(|sockets| std::mem::take(&mut *sockets.borrow_mut()))
    }
}

#[cfg(test)]
mod tests;
