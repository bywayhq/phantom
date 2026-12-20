//! Records a browser's ClientHellos against a loopback origin that decrypts
//! Encrypted Client Hello, with the origin's HTTPS record served by a
//! loopback DNS-over-HTTPS server.
//!
//! The origin serves `https://server.phantom.test/` on a loopback address.
//! The DNS-over-HTTPS server answers that name's A query with the origin's
//! address, its AAAA query with no records, and its HTTPS query with one
//! ServiceMode record whose `ech` value names `public.phantom.test`. Every
//! other name is answered with NXDOMAIN. In the `accept` scenario the origin
//! holds the published key; in `reject` it holds another key, so the browser
//! sees a rejection with retry configurations and connects again.
//! `no-https-record` returns HTTPS NODATA and serves ordinary TLS without ECH.
//! `alternative-host` returns HTTPS NODATA for the logical origin and advertises
//! a separately named QUIC destination with its own HTTPS/ECH answer. It ends
//! after a complete labeled HTTP/3 probe and the page's final report.
//!
//! The DNS-over-HTTPS server listens on the origin's address, on the port
//! `--doh-port` names or on an ephemeral one. A fixed port lets a browser
//! policy name the template before the capture starts. At most eight DNS
//! connections run together. The capture keeps at most 256 query descriptions
//! and 64 KiB of query text. TLS handshakes and complete HTTP exchanges each
//! have a ten-second deadline. Exceeding a limit fails the capture.
//!
//! With `--quic`, the record lists `h3` before `h2`, and the origin also
//! serves HTTP/3 on the same address and UDP port through a BoringSSL QUIC
//! server holding the same key, so each QUIC connection's outer ClientHello,
//! the decrypted inner name, and how the browser ended the handshake are
//! recorded as well.
//!
//! `--identity <certificate.pem> <key.pem>` supplies a CA-signed leaf for
//! profile-local trust. The default identity is generated for Chromium.
//!
//! Standard error gets one `ready doh_template=<url> origin=<address>` line
//! once the listeners are bound, ending in ` spki=<base64>` with `--quic`:
//! the SHA-256 of the certificate's public key, for
//! `--ignore-certificate-errors-spki-list`. Standard error also reports
//! capture failures. A DNS-over-HTTPS failure stops the capture.
//! TCP ECH scenarios also emit `native_dns_https_rdata_hex=<hex>` before the
//! ready line, so a native DNS peer can serve the same HTTPS record.
//! `GET /native-dns-probe HTTP/1.1` returns a CORS-readable literal body for a
//! controller that checks browser-side body completion.
//! Standard output gets the fixture
//! after the page request has been answered and no connection has arrived
//! for the grace period.

use std::{
    collections::BTreeMap,
    env,
    error::Error,
    fmt,
    io::{self, Read as _, Write as _},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use btls::{
    error::ErrLib,
    hpke::HpkeKey,
    pkey::PKey,
    ssl::{
        AlpnError, ErrorCode, NameType, Ssl, SslAcceptor, SslAcceptorBuilder, SslContextBuilder,
        SslEchKeys, SslMethod, SslVersion, select_next_proto,
    },
    x509::X509,
};
use bytes::Bytes;
use phantom_quic_btls::{QuicServerConfig, ServerHandshakeData};
use phantom_testkit::tls::{
    CaptureError, CaptureLimits, ClientHelloDecodeError, ClientHelloSummary, EchOuterExtension,
    TEST_ECH_KEYS, capture_client_hello, ech_config, ech_config_list,
};
use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{Notify, oneshot},
    task::{Id, JoinError, JoinHandle, JoinSet},
    time::{Instant, sleep_until, timeout},
};
use tokio_btls::SslStream;

const HOSTNAME: &str = "server.phantom.test";
const PUBLIC_NAME: &str = "public.phantom.test";
const HTTP1_ALPN_WIRE: &[u8] = b"\x08http/1.1";
const H3_ALPN_WIRE: &[u8] = b"\x02h3";
const PAGE: &[u8] = b"<!doctype html><meta charset=utf-8><link rel=icon href=\"data:,\">ok\n";
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(60);
const GRACE_PERIOD: Duration = Duration::from_secs(3);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONNECTIONS: usize = 8;
const MAX_DOH_QUERIES: usize = 256;
const MAX_DOH_QUERY_BYTES: usize = 64 * 1024;
const MAX_REQUEST_HEAD: usize = 64 * 1024;
const CAPTURE_LIMITS: CaptureLimits = CaptureLimits::new(128 * 1024, 128 * 1024, 16);
const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_TYPE_HTTPS: u16 = 65;
const DNS_TTL: u32 = 60;

type CaptureResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

#[path = "capture_ech_client_hello/alternative_host.rs"]
mod alternative_host;
#[path = "capture_ech_client_hello/resumption.rs"]
mod resumption;

#[tokio::main(flavor = "current_thread")]
async fn main() -> CaptureResult<()> {
    let arguments = Arguments::parse(env::args().skip(1))?;
    let identity = match &arguments.identity {
        Some((certificate, private_key)) => {
            Identity::from_files(certificate, private_key, arguments.origin.ip())?
        }
        None => Identity::generate()?,
    };
    let ech = arguments.scenario.ech_setup()?;

    // Checked before binding, so the capture never listens beyond loopback.
    require_loopback(arguments.origin.ip(), "origin listener")?;
    let origin = TcpListener::bind(arguments.origin).await?;
    let origin_address = origin.local_addr()?;
    let doh = TcpListener::bind((origin_address.ip(), arguments.doh_port)).await?;
    let doh_address = doh.local_addr()?;
    let doh_template = format!("https://{doh_address}/dns-query");

    let queries = Arc::new(Mutex::new(Vec::new()));
    let doh_acceptor = identity.acceptor(None)?;
    let keys = ech.as_ref().map(|ech| &ech.keys);
    let resumption = arguments.resumption.map(resumption::Run::new).transpose()?;
    let origin_acceptor = if let Some(run) = &resumption {
        let mut builder = identity.acceptor_builder(keys)?;
        builder.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        run.observe(&mut builder);
        builder.build()
    } else {
        identity.acceptor(keys)?
    };
    let mut alternative_reservation = None;
    let quic = if arguments.quic {
        let crypto = identity.quic_server(keys.ok_or("QUIC requires an ECH scenario")?)?;
        let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        if matches!(arguments.scenario, Scenario::AlternativeHost) {
            let (endpoint, reservation) =
                alternative_host::bind(config, origin_address.ip()).await?;
            alternative_reservation = Some(reservation);
            Some(endpoint)
        } else {
            Some(quinn::Endpoint::server(config, origin_address)?)
        }
    } else {
        None
    };

    let alternative = alternative_reservation
        .as_ref()
        .map(|reservation| {
            alternative_host::AlternativeHost::new(origin_address, reservation.local_addr()?)
                .map(Arc::new)
        })
        .transpose()?;
    let spki = quic.as_ref().map(|_| identity.spki_sha256()).transpose()?;
    if !arguments.quic
        && let Some(ech) = &ech
    {
        write_native_dns_metadata(&mut io::stderr().lock(), &ech.published)?;
    }
    let mut doh_capture = DohCapture::start(
        doh,
        doh_acceptor,
        Arc::clone(&queries),
        DnsAnswers {
            address: origin_address.ip(),
            port: origin_address.port(),
            ech_config_list: ech
                .as_ref()
                .filter(|_| alternative.is_none())
                .map(|ech| ech.published.clone()),
            quic: arguments.quic,
            alternative: alternative.clone(),
        },
    );
    match &spki {
        Some(spki) => {
            eprintln!("ready doh_template={doh_template} origin={origin_address} spki={spki}")
        }
        None => eprintln!("ready doh_template={doh_template} origin={origin_address}"),
    }
    let captured = Arc::new(Captured {
        resumption: resumption.clone(),
        alternative: alternative.clone(),
        ..Captured::default()
    });
    let mut tasks = JoinSet::new();
    let mut tcp_workers = std::collections::BTreeMap::new();
    let started = Instant::now();
    let mut last_event = started;
    let mut arrivals = 0;
    let capture_result: CaptureResult<()> = async {
        while arrivals < MAX_CONNECTIONS {
            let deadline = if captured.page_served() {
                last_event + GRACE_PERIOD
            } else {
                started + ACCEPT_TIMEOUT
            };
            tokio::select! {
                request = resumption::Run::retirement_requested(resumption.as_deref()) => {
                    let run = resumption.as_ref().ok_or("resumption owner disappeared")?;
                    run.retire_workers(request, &mut tasks, &mut tcp_workers, &origin_acceptor).await?;
                }
                result = doh_capture.wait() => {
                    result?;
                    return Err("DNS-over-HTTPS listener stopped during capture".into());
                }
                accepted = origin.accept() => {
                    let (tcp, peer) = accepted?;
                    require_loopback(peer.ip(), "origin peer")?;
                    let (slot, handle) = spawn_origin_tcp(
                        &mut tasks,
                        tcp,
                        peer,
                        origin_acceptor.clone(),
                        Arc::clone(&captured),
                    );
                    if resumption.is_some() {
                        tcp_workers.insert(handle.id(), (slot, handle));
                    }
                    arrivals += 1;
                    last_event = Instant::now();
                }
                incoming = accept_quic(quic.as_ref()) => {
                    let Some(incoming) = incoming else { break };
                    if !incoming.remote_address().ip().is_loopback() {
                        incoming.refuse();
                        continue;
                    }
                    spawn_origin_quic(&mut tasks, incoming, Arc::clone(&captured));
                    arrivals += 1;
                    last_event = Instant::now();
                }
                () = captured.served.notified() => last_event = Instant::now(),
                () = sleep_until(deadline) => break,
            }
        }
        Ok(())
    }
    .await;
    let finish_result = finish_capture(capture_result, tasks, doh_capture).await;
    if let Some(endpoint) = &quic {
        endpoint.close(0_u32.into(), b"capture finished");
    }
    let idle: CaptureResult<()> = async {
        if let Some(endpoint) = &quic
            && alternative.is_some()
        {
            timeout(HANDSHAKE_TIMEOUT, endpoint.wait_idle()).await?;
        }
        Ok(())
    }
    .await;
    capture_errors(
        [finish_result.err(), idle.err()]
            .into_iter()
            .flatten()
            .collect(),
    )?;
    let queries = queries
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let alternative_indexes = alternative.as_ref().map(|alternative| {
        (
            alternative,
            alternative_host::SerializedIndexes::new(&captured),
        )
    });
    let (connections, quic_connections) = captured.take();
    if !captured.page_served() {
        return Err(format!(
            "no page request completed after {} DNS-over-HTTPS queries, {} TCP connections, and {} QUIC connections",
            queries.len(),
            connections.len(),
            quic_connections.len()
        )
        .into());
    }
    let captured_at = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut output = io::BufWriter::new(io::stdout().lock());
    writeln!(output, "format=phantom-ech-client-hello-v2")?;
    writeln!(output, "captured_at_unix={captured_at}")?;
    writeln!(output, "browser={}", arguments.browser)?;
    writeln!(output, "browser_version={}", arguments.browser_version)?;
    writeln!(output, "operating_system={}", arguments.operating_system)?;
    writeln!(output, "scenario={}", arguments.scenario.name())?;
    writeln!(output, "hostname={HOSTNAME}")?;
    writeln!(output, "public_name={PUBLIC_NAME}")?;
    writeln!(output, "listen_address={origin_address}")?;
    writeln!(output, "doh_template={doh_template}")?;
    if arguments.identity.is_some() {
        writeln!(
            output,
            "certificate_sha256={}",
            hex(&btls::sha::sha256(&identity.certificate))
        )?;
    }
    writeln!(output, "dns_configuration={}", arguments.dns_configuration)?;
    writeln!(output, "launch_mode={}", arguments.launch_mode)?;
    writeln!(
        output,
        "launch_arguments={}",
        arguments
            .launch_arguments
            .replace("<origin-port>", &origin_address.port().to_string())
    )?;
    writeln!(
        output,
        "dns_https_alpn={}",
        match (ech.as_ref(), arguments.quic) {
            (None, _) => "",
            _ if alternative.is_some() => "",
            (Some(_), true) => "h3,h2",
            (Some(_), false) => "h2",
        }
    )?;
    writeln!(
        output,
        "dns_ech_config_list_hex={}",
        ech.as_ref()
            .filter(|_| alternative.is_none())
            .map_or_else(String::new, |ech| hex(&ech.published))
    )?;
    writeln!(
        output,
        "server_ech_config_hex={}",
        ech.as_ref()
            .map_or_else(String::new, |ech| hex(&ech.server))
    )?;
    if ech.is_none() {
        writeln!(output, "dns_https_answer=nodata")?;
    }
    // Only lookups of the test origin are recorded; the rest are the fresh
    // profile's background requests, which get NXDOMAIN.
    let (origin_queries, other_queries): (Vec<_>, Vec<_>) =
        queries.iter().partition(|query| query.ends_with(HOSTNAME));
    writeln!(output, "dns_other_query_count={}", other_queries.len())?;
    writeln!(output, "dns_query_count={}", origin_queries.len())?;
    for (index, query) in origin_queries.iter().enumerate() {
        writeln!(output, "dns_query_{index}={query}")?;
    }
    writeln!(output, "connection_count={}", connections.len())?;
    for (index, connection) in connections.iter().enumerate() {
        connection.write(&mut output, index)?;
    }
    writeln!(output, "quic_connection_count={}", quic_connections.len())?;
    for (index, connection) in quic_connections.iter().enumerate() {
        connection.write(&mut output, index)?;
    }
    if let Some(run) = &resumption {
        run.write(&mut output)?;
    }
    if let Some((alternative, indexes)) = alternative_indexes {
        alternative.write(&mut output, &indexes)?;
    }
    output.flush()?;
    Ok(())
}

async fn finish_capture(
    capture_result: CaptureResult<()>,
    mut tasks: JoinSet<CaptureResult<()>>,
    mut doh_capture: DohCapture,
) -> CaptureResult<()> {
    let mut errors = Vec::new();
    if let Err(error) = capture_result {
        errors.push(error);
    }
    // Let handshakes already under way finish; an idle preconnect that never
    // sends a request is recorded as it stands.
    if errors.is_empty() {
        let grace_result = timeout(GRACE_PERIOD, async {
            while !tasks.is_empty() {
                tokio::select! {
                    result = doh_capture.wait() => {
                        result?;
                        return Err("DNS-over-HTTPS listener stopped during capture grace".into());
                    }
                    result = tasks.join_next() => {
                        if let Some(result) = result {
                            result??;
                        }
                    }
                }
            }
            Ok::<(), Box<dyn Error + Send + Sync>>(())
        })
        .await;
        // Idle origin preconnects may use the entire grace period.
        if let Ok(Err(error)) = grace_result {
            errors.push(error);
        }
    }
    tasks.abort_all();
    while let Some(result) = tasks.join_next().await {
        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => errors.push(error),
            // These tasks were deliberately stopped after the grace period.
            Err(error) if error.is_cancelled() => {}
            Err(error) => errors.push(error.into()),
        }
    }
    if let Err(error) = doh_capture.stop().await {
        errors.push(error);
    }
    capture_errors(errors)
}

async fn accept_quic(endpoint: Option<&quinn::Endpoint>) -> Option<quinn::Incoming> {
    match endpoint {
        Some(endpoint) => endpoint.accept().await,
        None => std::future::pending().await,
    }
}

/// Recorded connections by transport, each in its arrival slot.
#[derive(Default)]
struct Slots {
    tcp: Vec<Option<Connection>>,
    quic: Vec<Option<QuicConnection>>,
}

/// The connections recorded so far, each in its arrival slot.
#[derive(Default)]
struct Captured {
    resumption: Option<Arc<resumption::Run>>,
    alternative: Option<Arc<alternative_host::AlternativeHost>>,
    slots: Mutex<Slots>,
    page_served: std::sync::atomic::AtomicBool,
    served: Notify,
    #[cfg(test)]
    serving_fault: Mutex<Option<tests::origin_serving_contract::ServingFault>>,
    #[cfg(test)]
    quic_serving_fault: Mutex<Option<tests::quic_serving_contract::QuicServingFault>>,
    #[cfg(test)]
    quic_response_delivery:
        Mutex<Option<tests::quic_serving_contract::response_delivery::ResponseDelivery>>,
    #[cfg(test)]
    quic_request_fault:
        Mutex<Option<tests::quic_serving_contract::request_resolution_contract::RequestFault>>,
}

impl Captured {
    fn lock(&self) -> std::sync::MutexGuard<'_, Slots> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn reserve_tcp(&self) -> usize {
        let mut slots = self.lock();
        slots.tcp.push(None);
        slots.tcp.len() - 1
    }

    fn reserve_quic(&self) -> usize {
        let mut slots = self.lock();
        slots.quic.push(None);
        slots.quic.len() - 1
    }

    fn store_tcp(&self, slot: usize, connection: Connection) {
        let served = connection.request_served;
        self.lock().tcp[slot] = Some(connection);
        if served && self.resumption.is_none() && self.alternative.is_none() {
            self.mark_served();
        }
    }

    fn store_quic(&self, slot: usize, connection: QuicConnection) {
        let served = connection.request_served;
        self.lock().quic[slot] = Some(connection);
        if served && self.alternative.is_none() {
            self.mark_served();
        }
    }

    fn mark_served(&self) {
        self.page_served
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.served.notify_one();
    }

    fn page_served(&self) -> bool {
        self.page_served.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Returns the connections whose ClientHello arrived, in arrival order.
    fn take(&self) -> (Vec<Connection>, Vec<QuicConnection>) {
        let mut slots = self.lock();
        (
            slots.tcp.drain(..).flatten().collect(),
            slots.quic.drain(..).flatten().collect(),
        )
    }
}

#[derive(Clone, Copy)]
enum Scenario {
    Accept,
    Reject,
    NoHttpsRecord,
    AlternativeHost,
}

impl Scenario {
    const fn name(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Reject => "reject",
            Self::NoHttpsRecord => "no-https-record",
            Self::AlternativeHost => "alternative-host",
        }
    }

    fn ech_setup(self) -> CaptureResult<Option<EchSetup>> {
        let (config_id, server_key) = match self {
            Self::Accept => (1, &TEST_ECH_KEYS[0]),
            Self::Reject | Self::AlternativeHost => (2, &TEST_ECH_KEYS[1]),
            Self::NoHttpsRecord => return Ok(None),
        };
        let published = if matches!(self, Self::AlternativeHost) {
            ech_config(2, &TEST_ECH_KEYS[1], PUBLIC_NAME)
        } else {
            ech_config(1, &TEST_ECH_KEYS[0], PUBLIC_NAME)
        };
        let server = ech_config(config_id, server_key, PUBLIC_NAME);
        let mut keys = SslEchKeys::builder()?;
        keys.add_key(
            true,
            &server,
            HpkeKey::dhkem_p256_sha256(&server_key.private_key)?,
        )?;
        Ok(Some(EchSetup {
            published: ech_config_list(&[published]),
            server,
            keys: keys.build(),
        }))
    }
}

struct EchSetup {
    published: Vec<u8>,
    server: Vec<u8>,
    keys: SslEchKeys,
}

struct Arguments {
    doh_port: u16,
    quic: bool,
    identity: Option<(PathBuf, PathBuf)>,
    resumption: Option<resumption::Mode>,
    scenario: Scenario,
    origin: SocketAddr,
    browser: String,
    browser_version: String,
    operating_system: String,
    dns_configuration: String,
    launch_mode: String,
    launch_arguments: String,
}

impl Arguments {
    fn parse(mut values: impl Iterator<Item = String>) -> CaptureResult<Self> {
        let usage = concat!(
            "usage: capture_ech_client_hello [--doh-port <port>] [--quic] [--identity <certificate.pem> <key.pem>] [--resumption <early-accept|early-reject|ech-retry>] <accept|reject|no-https-record|alternative-host> ",
            "<loopback-address:port> ",
            "<browser> <browser-version> <operating-system> <dns-configuration> <launch-mode> ",
            "<launch-arguments>"
        );
        let mut first = values.next().ok_or(usage)?;
        let mut doh_port = 0;
        let mut quic = false;
        if first == "--doh-port" {
            doh_port = values.next().ok_or(usage)?.parse::<u16>()?;
            first = values.next().ok_or(usage)?;
        }
        if first == "--quic" {
            quic = true;
            first = values.next().ok_or(usage)?;
        }
        let identity = if first == "--identity" {
            let certificate = PathBuf::from(values.next().ok_or(usage)?);
            let private_key = PathBuf::from(values.next().ok_or(usage)?);
            first = values.next().ok_or(usage)?;
            Some((certificate, private_key))
        } else {
            None
        };
        let resumption = if first == "--resumption" {
            let mode = values.next().ok_or(usage)?.parse::<resumption::Mode>()?;
            first = values.next().ok_or(usage)?;
            Some(mode)
        } else {
            None
        };
        let scenario = match first.as_str() {
            "accept" => Scenario::Accept,
            "reject" => Scenario::Reject,
            "no-https-record" => Scenario::NoHttpsRecord,
            "alternative-host" => Scenario::AlternativeHost,
            _ => return Err(usage.into()),
        };
        let origin = values.next().ok_or(usage)?.parse::<SocketAddr>()?;
        let mut text = || values.next().ok_or(usage);
        let parsed = Self {
            doh_port,
            quic,
            identity,
            resumption,
            scenario,
            origin,
            browser: text()?,
            browser_version: text()?,
            operating_system: text()?,
            dns_configuration: text()?,
            launch_mode: text()?,
            launch_arguments: text()?,
        };
        if values.next().is_some() {
            return Err(usage.into());
        }
        if parsed.resumption.is_some()
            && (parsed.quic || !matches!(parsed.scenario, Scenario::Accept))
        {
            return Err("resumption requires the TCP accept scenario".into());
        }
        if parsed.quic && matches!(parsed.scenario, Scenario::NoHttpsRecord) {
            return Err("no-https-record requires TCP".into());
        }
        if matches!(parsed.scenario, Scenario::AlternativeHost)
            && (!parsed.quic
                || !(parsed.browser.eq_ignore_ascii_case("firefox")
                    || parsed.browser.eq_ignore_ascii_case("Mozilla Firefox"))
                || parsed.identity.is_none()
                || parsed.resumption.is_some())
        {
            return Err(
                "alternative-host requires Firefox QUIC with identity and without resumption"
                    .into(),
            );
        }
        for value in [
            &parsed.browser,
            &parsed.browser_version,
            &parsed.operating_system,
            &parsed.dns_configuration,
            &parsed.launch_mode,
            &parsed.launch_arguments,
        ] {
            if value.contains(['\r', '\n']) {
                return Err("every argument must fit on one fixture line".into());
            }
        }
        Ok(parsed)
    }
}

const MAX_IDENTITY_BYTES: u64 = 128 * 1024;

fn read_identity(path: &Path) -> CaptureResult<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_IDENTITY_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_IDENTITY_BYTES {
        return Err("PEM identity exceeds 128 KiB".into());
    }
    Ok(bytes)
}

struct Identity {
    certificate: Vec<u8>,
    private_key: Vec<u8>,
}

impl Identity {
    fn from_files(certificate: &Path, private_key: &Path, address: IpAddr) -> CaptureResult<Self> {
        Self::from_pem(
            &read_identity(certificate)?,
            &read_identity(private_key)?,
            address,
        )
    }

    fn from_pem(certificate: &[u8], private_key: &[u8], address: IpAddr) -> CaptureResult<Self> {
        let certificate = X509::from_pem(certificate)?;
        if [
            b"-----BEGIN ENCRYPTED PRIVATE KEY-----".as_slice(),
            b"Proc-Type: 4,ENCRYPTED".as_slice(),
        ]
        .iter()
        .any(|marker| {
            private_key
                .windows(marker.len())
                .any(|part| part == *marker)
        }) {
            return Err("private key must be unencrypted PEM".into());
        }
        let private_key = PKey::private_key_from_pem(private_key)?;
        if !certificate.public_key()?.public_eq(&private_key) {
            return Err("certificate and private key do not match".into());
        }
        if !certificate.check_host(HOSTNAME)?
            || !certificate.check_host(PUBLIC_NAME)?
            || !certificate.check_ip_asc(&address.to_string())?
        {
            return Err("certificate must cover the origin, ECH public name, and DoH IP".into());
        }
        Ok(Self {
            certificate: certificate.to_der()?,
            private_key: private_key.private_key_to_der_pkcs8()?,
        })
    }

    fn generate() -> CaptureResult<Self> {
        let mut params = CertificateParams::new(vec![
            HOSTNAME.to_owned(),
            PUBLIC_NAME.to_owned(),
            "127.0.0.1".to_owned(),
        ])?;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let certificate = params.self_signed(&key)?;
        Ok(Self {
            certificate: certificate.der().to_vec(),
            private_key: key.serialize_der(),
        })
    }

    fn acceptor(&self, ech_keys: Option<&SslEchKeys>) -> CaptureResult<SslAcceptor> {
        Ok(self.acceptor_builder(ech_keys)?.build())
    }

    fn acceptor_builder(&self, ech_keys: Option<&SslEchKeys>) -> CaptureResult<SslAcceptorBuilder> {
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
        let certificate = X509::from_der(&self.certificate)?;
        builder.set_certificate(&certificate)?;
        let private_key = PKey::private_key_from_pkcs8(&self.private_key)?;
        builder.set_private_key(&private_key)?;
        builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
        builder.set_alpn_select_callback(|_, offered| {
            select_next_proto(HTTP1_ALPN_WIRE, offered).ok_or(AlpnError::NOACK)
        });
        if let Some(keys) = ech_keys {
            builder.set_ech_keys(keys)?;
        }
        Ok(builder)
    }

    /// A TLS 1.3 QUIC server that selects `h3` and holds `ech_keys`.
    fn quic_server(&self, ech_keys: &SslEchKeys) -> CaptureResult<QuicServerConfig> {
        let mut builder = SslContextBuilder::new(SslMethod::tls())?;
        let certificate = X509::from_der(&self.certificate)?;
        builder.set_certificate(&certificate)?;
        let private_key = PKey::private_key_from_pkcs8(&self.private_key)?;
        builder.set_private_key(&private_key)?;
        builder.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        builder.set_alpn_select_callback(|_, offered| {
            select_next_proto(H3_ALPN_WIRE, offered).ok_or(AlpnError::NOACK)
        });
        builder.set_ech_keys(ech_keys)?;
        Ok(QuicServerConfig::new(builder.build()))
    }

    /// The base64 SHA-256 of the certificate's SubjectPublicKeyInfo, as
    /// Chromium's `--ignore-certificate-errors-spki-list` takes it.
    fn spki_sha256(&self) -> CaptureResult<String> {
        let spki = X509::from_der(&self.certificate)?
            .public_key()?
            .public_key_to_der()?;
        Ok(base64(&btls::sha::sha256(&spki)))
    }
}

#[derive(Clone)]
struct Connection {
    records: Vec<Vec<u8>>,
    outer_server_name: Option<Vec<u8>>,
    extension_types: Vec<u16>,
    ech: Option<Vec<u8>>,
    handshake: Result<(), String>,
    ech_accepted: bool,
    inner_server_name: Option<String>,
    request_served: bool,
}

impl Connection {
    fn write(&self, output: &mut impl io::Write, index: usize) -> io::Result<()> {
        let prefix = format!("connection_{index}");
        writeln!(output, "{prefix}_record_count={}", self.records.len())?;
        for (record, bytes) in self.records.iter().enumerate() {
            writeln!(output, "{prefix}_record_{record}_hex={}", hex(bytes))?;
        }
        write_client_hello_fields(
            output,
            &prefix,
            &self.extension_types,
            self.outer_server_name.as_deref(),
            self.ech.as_deref(),
        )?;
        match &self.handshake {
            Ok(()) => writeln!(output, "{prefix}_handshake=ok")?,
            Err(error) => writeln!(output, "{prefix}_handshake=failed: {error}")?,
        }
        writeln!(output, "{prefix}_ech_accepted={}", self.ech_accepted)?;
        writeln!(
            output,
            "{prefix}_inner_server_name={}",
            self.inner_server_name.as_deref().unwrap_or_default()
        )?;
        writeln!(output, "{prefix}_request_served={}", self.request_served)
    }
}

/// Writes the outer ClientHello's extension types, server name, and
/// `encrypted_client_hello` fields.
fn write_client_hello_fields(
    output: &mut impl io::Write,
    prefix: &str,
    extension_types: &[u16],
    outer_server_name: Option<&[u8]>,
    ech: Option<&[u8]>,
) -> io::Result<()> {
    writeln!(
        output,
        "{prefix}_extension_types={}",
        extension_types
            .iter()
            .map(|value| format!("{value:#06x}"))
            .collect::<Vec<_>>()
            .join(",")
    )?;
    writeln!(
        output,
        "{prefix}_outer_server_name={}",
        outer_server_name
            .map(String::from_utf8_lossy)
            .unwrap_or_default()
    )?;
    match ech.and_then(EchOuterExtension::parse) {
        Some(ech) => writeln!(
            output,
            "{prefix}_ech_outer=kdf={:#06x},aead={:#06x},config_id={},enc_length={},payload_length={}",
            ech.kdf_id, ech.aead_id, ech.config_id, ech.enc_length, ech.payload_length
        ),
        None => writeln!(output, "{prefix}_ech_outer=absent"),
    }
}

fn spawn_origin_tcp(
    tasks: &mut JoinSet<CaptureResult<()>>,
    tcp: TcpStream,
    peer: SocketAddr,
    acceptor: SslAcceptor,
    captured: Arc<Captured>,
) -> (usize, tokio::task::AbortHandle) {
    let slot = captured.reserve_tcp();
    let handle = tasks.spawn(async move {
        match record_tcp(tcp, acceptor, captured, slot).await {
            Ok(()) => Ok(()),
            Err(error) => {
                eprintln!("TCP connection from {peer} failed: {error}");
                if is_origin_peer_observation(error.as_ref()) {
                    Ok(())
                } else {
                    Err(error)
                }
            }
        }
    });
    (slot, handle)
}

/// Records one TCP connection's ClientHello and handshake, then serves the
/// page, storing the record in `slot` before and after serving.
async fn record_tcp(
    mut tcp: TcpStream,
    acceptor: SslAcceptor,
    captured: Arc<Captured>,
    slot: usize,
) -> CaptureResult<()> {
    let capture = capture_client_hello(
        &mut tcp,
        tokio::time::Instant::now() + HANDSHAKE_TIMEOUT,
        CAPTURE_LIMITS,
    )
    .await?;
    let summary = capture.summary()?;
    let records = capture
        .records()
        .iter()
        .map(|record| record.wire_bytes().to_vec())
        .collect::<Vec<_>>();
    let mut connection = Connection {
        records: records.clone(),
        outer_server_name: summary.server_name().map(<[u8]>::to_vec),
        extension_types: summary.extension_types().to_vec(),
        ech: summary.encrypted_client_hello().map(<[u8]>::to_vec),
        handshake: Ok(()),
        ech_accepted: false,
        inner_server_name: None,
        request_served: false,
    };
    let replayed = Replayed {
        prefix: records.concat(),
        offset: 0,
        inner: tcp,
    };
    let mut ssl = Ssl::new(acceptor.context())?;
    if let Some(run) = &captured.resumption {
        run.configure(&mut ssl, slot, &records.concat());
    }
    let mut tls = SslStream::new(ssl, replayed)?;
    if let Some(run) = captured.resumption.clone() {
        return run.serve(tls, captured, slot, connection).await;
    }
    match timeout(HANDSHAKE_TIMEOUT, Pin::new(&mut tls).accept()).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            connection.handshake = Err(error.to_string());
            captured.store_tcp(slot, connection);
            return Ok(());
        }
        Err(_) => {
            connection.handshake = Err("timed out".to_owned());
            captured.store_tcp(slot, connection);
            return Ok(());
        }
    }
    connection.ech_accepted = tls.ssl().ech_accepted();
    connection.inner_server_name = tls.ssl().servername(NameType::HOST_NAME).map(str::to_owned);
    captured.store_tcp(slot, connection.clone());
    // A browser that rejected the outer handshake closes it with an alert,
    // which surfaces here as a read error or end of stream.
    let serving = match &captured.alternative {
        Some(alternative) => alternative.serve_tcp(&mut tls, &captured, slot).await,
        None => serve_page(&mut tls).await,
    };
    #[cfg(test)]
    let serving = tests::origin_serving_contract::observe_serving(serving, &captured, slot);
    connection.request_served = matches!(serving, Ok(true));
    captured.store_tcp(slot, connection);
    match serving {
        Ok(_) => Ok(()),
        Err(error) if is_origin_peer_observation(&error) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn is_origin_peer_observation(mut error: &(dyn Error + 'static)) -> bool {
    loop {
        if let Some(error) = error.downcast_ref::<CaptureError>() {
            return match error {
                CaptureError::Io(error) => is_origin_peer_observation(error),
                CaptureError::DeadlineExceeded
                | CaptureError::TruncatedInput
                | CaptureError::RecordTooLarge { .. }
                | CaptureError::RecordLimitExceeded { .. }
                | CaptureError::WireLimitExceeded { .. }
                | CaptureError::HandshakeLimitExceeded { .. }
                | CaptureError::NonHandshakeRecord { .. }
                | CaptureError::EmptyHandshakeFragment
                | CaptureError::UnexpectedHandshakeType { .. }
                | CaptureError::TrailingBytes { .. } => true,
                _ => false,
            };
        }
        if let Some(error) = error.downcast_ref::<ClientHelloDecodeError>() {
            return matches!(
                error,
                ClientHelloDecodeError::UnexpectedHandshakeType { .. }
                    | ClientHelloDecodeError::Truncated { .. }
                    | ClientHelloDecodeError::LengthOutOfRange { .. }
                    | ClientHelloDecodeError::InvalidVectorLength { .. }
                    | ClientHelloDecodeError::DuplicateExtension { .. }
                    | ClientHelloDecodeError::TrailingHandshakeBytes { .. }
                    | ClientHelloDecodeError::TrailingClientHelloBytes { .. }
                    | ClientHelloDecodeError::TrailingExtensionBytes { .. }
                    | ClientHelloDecodeError::EmptyAlpnProtocol
                    | ClientHelloDecodeError::EmptyServerName { .. }
                    | ClientHelloDecodeError::DuplicateServerNameType { .. }
            );
        }
        if let Some(io) = error.downcast_ref::<io::Error>() {
            if matches!(
                io.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
            ) {
                return true;
            }
            match io.get_ref() {
                Some(cause) => {
                    error = cause;
                    continue;
                }
                None => return false,
            }
        }
        if let Some(ssl) = error.downcast_ref::<btls::ssl::Error>() {
            if ssl.code() == ErrorCode::ZERO_RETURN
                || (ssl.code() == ErrorCode::SYSCALL
                    && ssl.io_error().is_none()
                    && ssl.ssl_error().is_none())
            {
                return true;
            }
            // The pinned BoringSSL client sends ECH_REQUIRED after rejecting
            // ECH: ERR_LIB_SSL=16, SSL_R_TLSV1_ALERT_ECH_REQUIRED=1121.
            if ssl.code() == ErrorCode::SSL
                && ssl.ssl_error().is_some_and(|stack| {
                    !stack.errors().is_empty()
                        && stack
                            .errors()
                            .iter()
                            .all(|error| error.library_reason(ErrLib(16)) == Some(1121))
                })
            {
                return true;
            }
        }
        match error.source() {
            Some(cause) => error = cause,
            None => return false,
        }
    }
}

#[derive(Clone)]
struct QuicConnection {
    client_hello: Vec<u8>,
    outer_server_name: Option<Vec<u8>>,
    extension_types: Vec<u16>,
    ech: Option<Vec<u8>>,
    handshake: Result<(), String>,
    ech_accepted: bool,
    inner_server_name: Option<String>,
    request_served: bool,
}

impl QuicConnection {
    fn new(data: Option<&ServerHandshakeData>) -> Self {
        let client_hello = data
            .map(|data| data.client_hello().to_vec())
            .unwrap_or_default();
        let summary = ClientHelloSummary::from_handshake_bytes(&client_hello).ok();
        Self {
            outer_server_name: summary
                .as_ref()
                .and_then(|summary| summary.server_name().map(<[u8]>::to_vec)),
            extension_types: summary
                .as_ref()
                .map(|summary| summary.extension_types().to_vec())
                .unwrap_or_default(),
            ech: summary
                .as_ref()
                .and_then(|summary| summary.encrypted_client_hello().map(<[u8]>::to_vec)),
            client_hello,
            handshake: Ok(()),
            ech_accepted: data.is_some_and(ServerHandshakeData::ech_accepted),
            inner_server_name: data.and_then(|data| data.server_name().map(str::to_owned)),
            request_served: false,
        }
    }

    fn write(&self, output: &mut impl io::Write, index: usize) -> io::Result<()> {
        let prefix = format!("quic_connection_{index}");
        writeln!(
            output,
            "{prefix}_client_hello_hex={}",
            hex(&self.client_hello)
        )?;
        write_client_hello_fields(
            output,
            &prefix,
            &self.extension_types,
            self.outer_server_name.as_deref(),
            self.ech.as_deref(),
        )?;
        match &self.handshake {
            Ok(()) => writeln!(output, "{prefix}_handshake=ok")?,
            Err(error) => writeln!(output, "{prefix}_handshake=failed: {error}")?,
        }
        writeln!(output, "{prefix}_ech_accepted={}", self.ech_accepted)?;
        writeln!(
            output,
            "{prefix}_inner_server_name={}",
            self.inner_server_name.as_deref().unwrap_or_default()
        )?;
        writeln!(output, "{prefix}_request_served={}", self.request_served)
    }
}

fn spawn_origin_quic(
    tasks: &mut JoinSet<CaptureResult<()>>,
    incoming: quinn::Incoming,
    captured: Arc<Captured>,
) -> tokio::task::AbortHandle {
    let slot = captured.reserve_quic();
    tasks.spawn(record_quic(incoming, Arc::clone(&captured), slot))
}

/// Records one QUIC connection: the ClientHello the server read from its
/// Initial packets, what the server made of it, how the handshake ended,
/// and whether an HTTP/3 request was answered.
async fn record_quic(
    incoming: quinn::Incoming,
    captured: Arc<Captured>,
    slot: usize,
) -> CaptureResult<()> {
    let mut connecting = match incoming.accept() {
        Ok(connecting) => connecting,
        Err(error) => {
            let mut connection = QuicConnection::new(None);
            connection.handshake = Err(describe_quic_error(&error));
            captured.store_quic(slot, connection);
            return Ok(());
        }
    };
    let data = match timeout(HANDSHAKE_TIMEOUT, connecting.handshake_data()).await {
        Ok(Ok(data)) => data.downcast::<ServerHandshakeData>().ok(),
        Ok(Err(_)) | Err(_) => None,
    };
    let mut connection = QuicConnection::new(data.as_deref());
    let established = match timeout(HANDSHAKE_TIMEOUT, connecting).await {
        Ok(Ok(established)) => established,
        Ok(Err(error)) => {
            connection.handshake = Err(describe_quic_error(&error));
            captured.store_quic(slot, connection);
            return Ok(());
        }
        Err(_) => {
            connection.handshake = Err("timed out".to_owned());
            captured.store_quic(slot, connection);
            return Ok(());
        }
    };
    if let Some(alternative) = &captured.alternative {
        alternative.authenticated(slot, &connection, data.as_deref())?;
    }
    captured.store_quic(slot, connection.clone());
    serve_h3(
        established,
        captured
            .alternative
            .as_deref()
            .map(|alternative| (alternative, &*captured, slot)),
        || {
            connection.request_served = true;
            captured.store_quic(slot, connection.clone());
        },
        #[cfg(test)]
        (&captured, slot),
    )
    .await
}

/// Describes how a QUIC handshake ended, with the peer's close code in hex.
fn describe_quic_error(error: &quinn::ConnectionError) -> String {
    match error {
        quinn::ConnectionError::ConnectionClosed(close) => {
            format!("client closed with {:#x}", u64::from(close.error_code))
        }
        quinn::ConnectionError::ApplicationClosed(close) => {
            format!("client closed with application code {}", close.error_code)
        }
        other => other.to_string(),
    }
}

/// Answers each HTTP/3 request on the connection with the page, calling
/// `on_served` after the first, until the client closes it or stays idle.
async fn serve_h3(
    connection: quinn::Connection,
    alternative: Option<(&alternative_host::AlternativeHost, &Captured, usize)>,
    mut on_served: impl FnMut(),
    #[cfg(test)] observation: (&Captured, usize),
) -> CaptureResult<()> {
    let mut h3 = match timeout(
        HANDSHAKE_TIMEOUT,
        h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(connection)),
    )
    .await
    {
        Ok(Ok(h3)) => h3,
        Ok(Err(error)) if h3_connection_peer_observation(&error) => return Ok(()),
        Ok(Err(error)) => return Err(error.into()),
        Err(_) => return Ok(()),
    };
    let mut served = false;
    loop {
        let wait = if served {
            GRACE_PERIOD
        } else {
            HANDSHAKE_TIMEOUT
        };
        let resolver = match timeout(wait, h3.accept()).await {
            Ok(Ok(Some(resolver))) => resolver,
            Ok(Ok(None)) | Err(_) => return Ok(()),
            Ok(Err(error)) if h3_input_connection_peer_observation(&error) => return Ok(()),
            Ok(Err(error)) => return Err(error.into()),
        };
        let resolved = resolver.resolve_request().await;
        #[cfg(test)]
        let resolved = tests::quic_serving_contract::request_resolution_contract::observe_request(
            resolved,
            observation.0,
            observation.1,
        );
        let (request, mut stream) = match resolved {
            Ok(request) => request,
            Err(error) => {
                if matches!(&error, h3::error::StreamError::ConnectionError(_)) {
                    // Resolver connection errors store a shared fatal; drive its close before Drop.
                    match timeout(wait, h3.accept()).await {
                        Ok(Err(_)) => {}
                        Err(deadline) => {
                            return capture_errors(vec![Box::new(error), Box::new(deadline)]);
                        }
                        Ok(Ok(unexpected)) => {
                            let diagnostic = if unexpected.is_some() {
                                "HTTP/3 fatal handoff accepted another request"
                            } else {
                                "HTTP/3 fatal handoff returned a graceful end"
                            };
                            drop(unexpected);
                            return capture_errors(vec![
                                Box::new(error),
                                Box::new(io::Error::other(diagnostic)),
                            ]);
                        }
                    }
                }
                if h3_request_peer_observation(&error) {
                    return Ok(());
                }
                return Err(error.into());
            }
        };
        let alternative_response = match alternative {
            Some((alternative, _, slot)) => Some(alternative.response("h3", slot, &request).await?),
            None => None,
        };
        let response_body = alternative_response.as_ref().map_or_else(
            || Bytes::from_static(PAGE),
            |response| response.body.clone(),
        );
        let response = http::Response::builder()
            .status(200)
            .header("content-type", "text/html")
            .body(())?;
        let sent = async {
            stream.send_response(response).await?;
            stream.send_data(response_body).await?;
            stream.finish().await
        }
        .await;
        #[cfg(test)]
        let sent = tests::quic_serving_contract::response_delivery::observe_response_delivery(
            sent,
            observation.0,
            observation.1,
        )
        .await;

        if let Err(error) = &sent
            && !h3_response_peer_observation(error)
        {
            return sent.map_err(Into::into);
        }

        if sent.is_ok()
            && let (Some((alternative, captured, _)), Some(response)) =
                (alternative, &alternative_response)
        {
            alternative.completed(response, captured)?;
        }
        if sent.is_ok() && !served {
            served = true;
            on_served();
        }
    }
}

fn h3_request_peer_observation(error: &h3::error::StreamError) -> bool {
    use h3::error::{Code, StreamError};

    match error {
        StreamError::ConnectionError(error) => h3_input_connection_peer_observation(error),
        StreamError::StreamError { code, .. }
            if matches!(*code, Code::H3_REQUEST_INCOMPLETE | Code::H3_MESSAGE_ERROR) =>
        {
            true
        }
        _ => h3_response_peer_observation(error),
    }
}

fn h3_input_connection_peer_observation(error: &h3::error::ConnectionError) -> bool {
    use h3::error::{Code, ConnectionError, LocalError};

    matches!(
        error,
        ConnectionError::Local {
            error: LocalError::Application { code, .. },
            ..
        } if matches!(
            *code,
            Code::H3_FRAME_UNEXPECTED | Code::H3_FRAME_ERROR | Code::QPACK_DECOMPRESSION_FAILED
        )
    ) || h3_connection_peer_observation(error)
}

fn h3_response_peer_observation(error: &h3::error::StreamError) -> bool {
    use h3::error::StreamError;

    if error.is_h3_no_error() {
        return true;
    }

    match error {
        StreamError::RemoteTerminate { .. } | StreamError::RemoteClosing => true,
        StreamError::ConnectionError(error) => h3_connection_peer_observation(error),
        _ => false,
    }
}

fn h3_connection_peer_observation(error: &h3::error::ConnectionError) -> bool {
    use h3::{error::ConnectionError, quic::ConnectionErrorIncoming};

    if error.is_h3_no_error() {
        return true;
    }

    match error {
        ConnectionError::Timeout
        | ConnectionError::Remote(
            ConnectionErrorIncoming::ApplicationClose { .. } | ConnectionErrorIncoming::Timeout,
        ) => true,
        ConnectionError::Remote(ConnectionErrorIncoming::Undefined(cause)) => cause
            .downcast_ref::<quinn::ConnectionError>()
            .is_some_and(|error| {
                matches!(
                    error,
                    quinn::ConnectionError::VersionMismatch
                        | quinn::ConnectionError::TransportError(_)
                        | quinn::ConnectionError::ConnectionClosed(_)
                        | quinn::ConnectionError::ApplicationClosed(_)
                        | quinn::ConnectionError::Reset
                        | quinn::ConnectionError::TimedOut
                )
            }),
        _ => false,
    }
}

async fn serve_page(stream: &mut (impl AsyncRead + AsyncWrite + Unpin)) -> io::Result<bool> {
    let Some(request) = read_request_head(stream).await? else {
        return Ok(false);
    };
    let (body, fields): (&[u8], &str) =
        if request.starts_with(b"GET /native-dns-probe HTTP/1.1\r\n") {
            (
                b"phantom-native-https-ok\n",
                "content-type: text/plain\r\naccess-control-allow-origin: *\r\n",
            )
        } else {
            (PAGE, "content-type: text/html\r\n")
        };
    let head = format!(
        "HTTP/1.1 200 OK\r\n{fields}content-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.shutdown().await?;
    Ok(true)
}

async fn read_request_head(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<Vec<u8>>> {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_REQUEST_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request head too long",
            ));
        }
        if stream.read(&mut byte).await? == 0 {
            return Ok(None);
        }
        head.push(byte[0]);
    }
    Ok(Some(head))
}

/// A stream that yields already captured ClientHello records before reading
/// the socket, so BoringSSL sees the connection from its first byte.
struct Replayed {
    prefix: Vec<u8>,
    offset: usize,
    inner: TcpStream,
}

impl AsyncRead for Replayed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = &self.prefix[self.offset..];
            let count = remaining.len().min(buffer.remaining());
            buffer.put_slice(&remaining[..count]);
            self.offset += count;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl AsyncWrite for Replayed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

#[derive(Clone)]
struct DnsAnswers {
    address: IpAddr,
    port: u16,
    ech_config_list: Option<Vec<u8>>,
    quic: bool,
    alternative: Option<Arc<alternative_host::AlternativeHost>>,
}

struct DohCapture {
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<CaptureResult<()>>>,
}

impl DohCapture {
    fn start(
        listener: TcpListener,
        acceptor: SslAcceptor,
        queries: Arc<Mutex<Vec<String>>>,
        answers: DnsAnswers,
    ) -> Self {
        let (shutdown, stopped) = oneshot::channel();
        Self {
            shutdown: Some(shutdown),
            task: Some(tokio::spawn(serve_doh(
                listener, acceptor, queries, answers, stopped,
            ))),
        }
    }

    async fn wait(&mut self) -> CaptureResult<()> {
        let Some(task) = &mut self.task else {
            return std::future::pending().await;
        };
        let result = task.await;
        self.task.take();
        result?
    }

    async fn stop(mut self) -> CaptureResult<()> {
        if let Some(shutdown) = self.shutdown.take() {
            // A closed receiver means the listener has already finished.
            let _ = shutdown.send(());
        }
        if self.task.is_some() {
            self.wait().await
        } else {
            Ok(())
        }
    }
}

impl Drop for DohCapture {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            // Cancellation drops the listener's JoinSet, which aborts its children.
            task.abort();
        }
    }
}

#[derive(Debug)]
struct CaptureFailures(Vec<Box<dyn Error + Send + Sync>>);

impl fmt::Display for CaptureFailures {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, error) in self.0.iter().enumerate() {
            if index != 0 {
                write!(formatter, "; additionally: ")?;
            }
            write!(formatter, "{error}")?;
        }
        Ok(())
    }
}

impl Error for CaptureFailures {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.0
            .first()
            .map(|error| &**error as &(dyn Error + 'static))
    }
}

fn capture_errors(mut errors: Vec<Box<dyn Error + Send + Sync>>) -> CaptureResult<()> {
    match errors.len() {
        0 => Ok(()),
        1 => Err(errors.remove(0)),
        _ => Err(Box::new(CaptureFailures(errors))),
    }
}

fn doh_child_result(
    result: Result<(Id, CaptureResult<()>), JoinError>,
    active: &mut BTreeMap<Id, Arc<Mutex<DohProgress>>>,
) -> CaptureResult<()> {
    let (id, result) = result?;
    active.remove(&id);
    match result {
        Err(error) if is_peer_close(&*error) => Ok(()),
        result => result,
    }
}

#[derive(Clone, Copy, Debug)]
enum DohStage {
    TlsHandshake,
    WaitingRequest,
    RequestHead,
    RequestBody,
    Response,
}

struct DohProgress {
    peer: SocketAddr,
    stage: DohStage,
    changed: Instant,
    queries: usize,
    origin_queries: usize,
    responses: usize,
}

impl DohProgress {
    fn new(peer: SocketAddr) -> Self {
        Self {
            peer,
            stage: DohStage::TlsHandshake,
            changed: Instant::now(),
            queries: 0,
            origin_queries: 0,
            responses: 0,
        }
    }

    fn enter(&mut self, stage: DohStage) {
        self.stage = stage;
        self.changed = Instant::now();
    }

    fn describe(&self) -> String {
        format!(
            "peer={} stage={:?} stage_ms={} queries={} origin_queries={} other_queries={} responses={}",
            self.peer,
            self.stage,
            self.changed.elapsed().as_millis(),
            self.queries,
            self.origin_queries,
            self.queries - self.origin_queries,
            self.responses,
        )
    }
}

fn is_peer_close(mut error: &(dyn Error + 'static)) -> bool {
    loop {
        if let Some(error) = error.downcast_ref::<io::Error>() {
            return matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
            );
        }
        if let Some(error) = error.downcast_ref::<btls::ssl::Error>() {
            if error.code() == ErrorCode::ZERO_RETURN {
                return true;
            }
            if error.code() == ErrorCode::SYSCALL
                && error.io_error().is_none()
                && error.ssl_error().is_none()
            {
                return true;
            }
        }
        match error.source() {
            Some(cause) => error = cause,
            None => return false,
        }
    }
}

async fn serve_doh(
    listener: TcpListener,
    acceptor: SslAcceptor,
    queries: Arc<Mutex<Vec<String>>>,
    answers: DnsAnswers,
    mut shutdown: oneshot::Receiver<()>,
) -> CaptureResult<()> {
    let mut children = JoinSet::new();
    let mut active = BTreeMap::new();
    let result: CaptureResult<()> = async {
        loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => return Ok(()),
                result = children.join_next_with_id(), if !children.is_empty() => {
                    if let Some(result) = result {
                        doh_child_result(result, &mut active)?;
                    }
                }
                accepted = listener.accept() => {
                    let (tcp, peer) = accepted?;
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                    // Completed children no longer consume a live connection slot.
                    while let Some(result) = children.try_join_next_with_id() {
                        doh_child_result(result, &mut active)?;
                    }
                    if children.len() == MAX_CONNECTIONS {
                        let details = active.values().map(|progress| {
                            progress.lock().unwrap_or_else(PoisonError::into_inner).describe()
                        }).collect::<Vec<_>>().join("; ");
                        let recorded = queries.lock().unwrap_or_else(PoisonError::into_inner).len();
                        return Err(format!(
                            "DNS-over-HTTPS connection limit exceeded: active={} recorded_queries={recorded}; {details}",
                            children.len(),
                        ).into());
                    }
                    let acceptor = acceptor.clone();
                    let queries = Arc::clone(&queries);
                    let answers = answers.clone();
                    let progress = Arc::new(Mutex::new(DohProgress::new(peer)));
                    let observed = Arc::clone(&progress);
                    let child = children.spawn(async move {
                        serve_doh_connection(tcp, &acceptor, &queries, &answers, &observed).await
                    });
                    active.insert(child.id(), progress);
                }
            }
        }
    }
    .await;
    let mut errors = Vec::new();
    if let Err(error) = result {
        errors.push(error);
    }
    children.abort_all();
    while let Some(result) = children.join_next_with_id().await {
        // Cancellation is expected only for children stopped by this owner.
        if matches!(&result, Err(error) if error.is_cancelled()) {
            continue;
        }
        if let Err(error) = doh_child_result(result, &mut active) {
            errors.push(error);
        }
    }
    capture_errors(errors)
}

async fn serve_doh_connection(
    tcp: TcpStream,
    acceptor: &SslAcceptor,
    queries: &Mutex<Vec<String>>,
    answers: &DnsAnswers,
    progress: &Mutex<DohProgress>,
) -> CaptureResult<()> {
    let mut tls = SslStream::new(Ssl::new(acceptor.context())?, tcp)?;
    timeout(HANDSHAKE_TIMEOUT, Pin::new(&mut tls).accept())
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "DNS-over-HTTPS TLS handshake timed out",
            )
        })??;
    loop {
        progress
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .enter(DohStage::WaitingRequest);
        // One deadline covers the header, body, response and flush together.
        let keep_alive = timeout(
            HANDSHAKE_TIMEOUT,
            doh_exchange(&mut tls, queries, answers, progress),
        )
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "DNS-over-HTTPS request timed out")
        })??;
        if !keep_alive {
            return Ok(());
        }
    }
}

async fn doh_exchange(
    tls: &mut SslStream<TcpStream>,
    queries: &Mutex<Vec<String>>,
    answers: &DnsAnswers,
    progress: &Mutex<DohProgress>,
) -> CaptureResult<bool> {
    // Reading the first byte separately distinguishes an idle keep-alive from
    // a request whose header has started, under the same exchange deadline.
    let mut first = [0_u8; 1];
    if tls.read(&mut first).await? == 0 {
        return Ok(false);
    }
    progress
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .enter(DohStage::RequestHead);
    let mut replayed = tokio::io::AsyncReadExt::chain(first.as_slice(), &mut *tls);
    let Some(head) = read_request_head(&mut replayed).await? else {
        return Ok(false);
    };
    let head = String::from_utf8_lossy(&head).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let content_length = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let message = if request_line.starts_with("POST ") {
        if content_length > 65_535 {
            return Err("DNS message too long".into());
        }
        let mut body = vec![0; content_length];
        progress
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .enter(DohStage::RequestBody);
        tls.read_exact(&mut body).await?;
        body
    } else {
        let target = request_line.split(' ').nth(1).unwrap_or_default();
        let encoded = target
            .split_once("dns=")
            .map(|(_, value)| value.split('&').next().unwrap_or_default())
            .unwrap_or_default();
        base64url_decode(encoded).ok_or("malformed dns parameter")?
    };
    let (response, description) = dns_response(&message, answers).ok_or("malformed DNS query")?;
    {
        let mut queries = queries.lock().unwrap_or_else(PoisonError::into_inner);
        if queries.len() == MAX_DOH_QUERIES {
            return Err("DNS-over-HTTPS query count limit exceeded".into());
        }
        let retained_bytes: usize = queries.iter().map(String::len).sum();
        if description.len() > MAX_DOH_QUERY_BYTES - retained_bytes {
            return Err("DNS-over-HTTPS query metadata byte limit exceeded".into());
        }
        let mut progress = progress.lock().unwrap_or_else(PoisonError::into_inner);
        progress.queries += 1;
        let origin_name = format!("_{}._https.{HOSTNAME}", answers.port);
        if description.split_once(' ').is_some_and(|(_, name)| {
            name == HOSTNAME || (answers.port != 443 && name == origin_name)
        }) {
            progress.origin_queries += 1;
        }
        progress.enter(DohStage::Response);
        queries.push(description);
    }
    let head = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/dns-message\r\ncontent-length: {}\r\ncache-control: max-age={DNS_TTL}\r\n\r\n",
        response.len()
    );
    tls.write_all(head.as_bytes()).await?;
    tls.write_all(&response).await?;
    tls.flush().await?;
    progress
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .responses += 1;
    Ok(true)
}

/// Answers one DNS query and describes it as `<type> <name>`.
fn dns_response(query: &[u8], answers: &DnsAnswers) -> Option<(Vec<u8>, String)> {
    let header = query.get(..12)?;
    let mut offset = 12;
    let mut labels = Vec::new();
    loop {
        let length = usize::from(*query.get(offset)?);
        offset += 1;
        if length == 0 {
            break;
        }
        if length > 63 {
            return None;
        }
        labels.push(String::from_utf8_lossy(query.get(offset..offset + length)?).to_lowercase());
        offset += length;
    }
    let record_type = u16::from_be_bytes([*query.get(offset)?, *query.get(offset + 1)?]);
    let question_end = offset + 4;
    let question = query.get(12..question_end)?;
    let name = labels.join(".");
    let routed = answers
        .alternative
        .as_ref()
        .filter(|alternative| alternative.owns_destination(&name));
    let destination_answers;
    let selected = if let Some(alternative) = routed {
        destination_answers = alternative.answers();
        &destination_answers
    } else {
        answers
    };
    let hostname = if routed.is_some() {
        alternative_host::HOST_B
    } else {
        HOSTNAME
    };
    let https_name = if selected.port == 443 {
        hostname.to_owned()
    } else {
        format!("_{}._https.{hostname}", selected.port)
    };

    let mut records = Vec::new();
    let mut rcode = 0;
    if name == hostname && record_type == DNS_TYPE_A {
        if let IpAddr::V4(address) = selected.address {
            records.push((DNS_TYPE_A, address.octets().to_vec()));
        }
    } else if name == hostname && record_type == DNS_TYPE_AAAA {
        if let IpAddr::V6(address) = selected.address {
            records.push((DNS_TYPE_AAAA, address.octets().to_vec()));
        }
    } else if (name == https_name || (routed.is_some() && name == hostname))
        && record_type == DNS_TYPE_HTTPS
    {
        if let Some(configs) = &selected.ech_config_list {
            records.push((DNS_TYPE_HTTPS, https_rdata(configs, selected.quic, None)));
        }
    } else if name != hostname && name != https_name {
        // NXDOMAIN
        rcode = 3;
    }

    let recursion_desired = u16::from_be_bytes([header[2], header[3]]) & 0x0100;
    let flags = 0x8080 | recursion_desired | rcode;
    let mut response = header[..2].to_vec();
    response.extend_from_slice(&flags.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&u16::try_from(records.len()).ok()?.to_be_bytes());
    response.extend_from_slice(&[0, 0, 0, 0]);
    response.extend_from_slice(question);
    for (kind, rdata) in records {
        // A pointer to the question name at offset 12.
        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&kind.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&DNS_TTL.to_be_bytes());
        response.extend_from_slice(&u16::try_from(rdata.len()).ok()?.to_be_bytes());
        response.extend_from_slice(&rdata);
    }
    if let Some(alternative) = &answers.alternative {
        alternative.record_dns(&name, query, &response)?;
    }
    Some((response, format!("{} {name}", type_name(record_type))))
}

/// One ServiceMode record for the origin itself: priority 1, the supplied
/// fixed capture hostname or TargetName `.`,
/// `alpn=h2`, or `alpn=h3,h2` for a QUIC capture, and `ech`.
fn https_rdata(ech_config_list: &[u8], quic: bool, target: Option<&str>) -> Vec<u8> {
    let alpn: &[u8] = if quic { b"\x02h3\x02h2" } else { b"\x02h2" };
    let mut rdata = vec![0x00, 0x01];
    if let Some(target) = target {
        for label in target.split('.') {
            rdata.push(label.len() as u8);
            rdata.extend_from_slice(label.as_bytes());
        }
    }
    rdata.push(0);
    rdata.extend_from_slice(&1_u16.to_be_bytes());
    rdata.extend_from_slice(&(alpn.len() as u16).to_be_bytes());
    rdata.extend_from_slice(alpn);
    rdata.extend_from_slice(&5_u16.to_be_bytes());
    rdata.extend_from_slice(&(ech_config_list.len() as u16).to_be_bytes());
    rdata.extend_from_slice(ech_config_list);
    rdata
}

fn write_native_dns_metadata(output: &mut impl io::Write, configs: &[u8]) -> io::Result<()> {
    // Firefox 157's native non-443 lookup compares TargetName with the origin's
    // canonical name; an explicit target avoids retaining the prefixed owner.
    writeln!(
        output,
        "native_dns_https_rdata_hex={}",
        hex(&https_rdata(configs, false, Some(HOSTNAME)))
    )
}

fn type_name(record_type: u16) -> String {
    match record_type {
        DNS_TYPE_A => "A".to_owned(),
        DNS_TYPE_AAAA => "AAAA".to_owned(),
        DNS_TYPE_HTTPS => "HTTPS".to_owned(),
        other => format!("TYPE{other}"),
    }
}

fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    let mut bits = 0_u32;
    let mut count = 0;
    let mut output = Vec::new();
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            b'=' => continue,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            output.push((bits >> count) as u8);
        }
    }
    Some(output)
}

fn require_loopback(address: IpAddr, role: &str) -> CaptureResult<()> {
    if address.is_loopback() {
        Ok(())
    } else {
        Err(format!("{role} must use a loopback address").into())
    }
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::new();
    for chunk in bytes.chunks(3) {
        let value = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |value, (index, byte)| {
                value | u32::from(*byte) << (16 - 8 * index)
            });
        for index in 0..4 {
            if index <= chunk.len() {
                output.push(char::from(
                    ALPHABET[(value >> (18 - 6 * index)) as usize & 63],
                ));
            } else {
                output.push('=');
            }
        }
    }
    output
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
#[path = "capture_ech_client_hello/tests.rs"]
mod tests;
