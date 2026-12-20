//! Public HTTP/3 early-data integration tests.
//!
//! Relays delay or gate server replies. Tests observe early dispatch before
//! allowing a held handshake to complete.

use std::{
    collections::HashMap,
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};

use bytes::{Buf, Bytes};
use http::{Method, Response, StatusCode};
use http_body_util::BodyExt;
use phantom::{
    AltSvcBrokenBackoff, AltSvcPolicy, AltSvcRace, AltSvcSnapshot, AltSvcSnapshotEntry,
    BuildErrorKind, Client, HttpProtocol, RequestErrorKind, RequestTimeoutOverrides, ResponseInfo,
    TimeoutOverride, TimeoutPhase,
    profile::{ClientProfile, Http3ClientSettings, browser::chrome},
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::mpsc,
    time::timeout,
};
use tracing::instrument::WithSubscriber;

use crate::support::{
    h3 as h3_support, http3_upgrade as http3_upgrade_support, tls as tls_support,
    tracing as tracing_support,
    tunnel_proxy::{ConnectionPeer, finish_with_cleanup},
};
use relay_peer::{RelayPeer, RelayWorkers, drain_deadline, stop_fixture_peer};

use h3_support::client_settings;
use tls_support::{TestIdentity, TestResult, tls_settings};
use tracing_support::OutcomeSubscriber;

const TEST_TIMEOUT: Duration = Duration::from_secs(20);
const RELAY_DELAY: Duration = Duration::from_millis(150);

/// A `GET` sent as early data that the server rejects is sent again on the
/// same connection after the handshake, as Chromium does, and the server
/// sees no other connection.
#[tokio::test]
async fn rejected_early_data_is_sent_again_on_the_same_connection() -> TestResult<()> {
    bounded(async {
        let identity = TestIdentity::generate()?;
        let endpoint = crate::support::h3::quic_server(
            server_config(&identity, true)?,
            (Ipv4Addr::LOCALHOST, 0).into(),
        )?;
        let (gate, open) = tokio::sync::watch::channel(true);
        let (relay, relay_task) = gated_relay(endpoint.local_addr()?, open).await?;
        let mut server_peer = None;
        let mut retained_client = None;
        let outcome: TestResult<()> = async {
            let (served_tx, mut served) = mpsc::unbounded_channel();
            let (read_tx, mut read) = mpsc::unbounded_channel::<()>();
            let declining = server_config(&identity, false)?;
            server_peer = Some(ConnectionPeer::spawn(async move {
                // The first connection learns a ticket; the second resumes with
                // early data the server accepts.
                for _ in 0..2 {
                    let path = serve_then_close(&endpoint, &mut read).await?;
                    let _ = served_tx.send(path);
                }
                // The server now declines early data, as after a key rotation.
                endpoint.set_server_config(Some(declining));
                let _ = served_tx.send(String::new());
                // The connection whose early data was rejected carries the
                // request, and no other connection follows.
                let path = serve_then_close(&endpoint, &mut read).await?;
                let _ = served_tx.send(path);
                expect_no_connection(&endpoint).await
            }));

            let session = early_data_client(&identity)?;
            retained_client = Some(session.clone());
            let fresh = OutcomeSubscriber::default();
            send(&session, relay, "/first")
                .with_subscriber(fresh.dispatch())
                .await?;
            assert_eq!(fresh.early_data_for("http3.response_head"), ["none"]);
            read_tx.send(())?;
            assert_eq!(served.recv().await.ok_or("server stopped")?, "/first");

            let accepted = send_before_opening_reply_gate(&session, relay, "/early", &gate).await?;
            assert_eq!(accepted, ["sent"]);
            read_tx.send(())?;
            assert_eq!(served.recv().await.ok_or("server stopped")?, "/early");
            assert_eq!(served.recv().await.ok_or("server stopped")?, "");

            let rejected =
                send_before_opening_reply_gate(&session, relay, "/rejected", &gate).await?;
            assert_eq!(rejected, ["sent", "after_handshake"]);
            read_tx.send(())?;
            assert_eq!(served.recv().await.ok_or("server stopped")?, "/rejected");

            server_peer.take().ok_or("server owner missing")?.await??;
            drop(session);
            Ok(())
        }
        .await;
        let cleanup = finish_with_cleanup(
            stop_fixture_peer(server_peer).await,
            stop_relay(relay_task).await,
        );
        drop(retained_client);

        finish_with_cleanup(outcome, cleanup)
    })
    .await
}

#[test]
fn early_data_requires_http3_session_tickets() -> TestResult<()> {
    let identity = TestIdentity::generate()?;
    let mut tcp_tls = tls_settings();
    tcp_tls.alpn_protocols = vec![Box::from(&b"http/1.1"[..])];
    let without_tickets =
        Client::builder(ClientProfile::new(tcp_tls).with_http3(client_settings()))
            .add_root_certificate_der(identity.root_der.clone())
            .http3_early_data(true)
            .build();
    let error = without_tickets
        .err()
        .ok_or("early data was accepted without session tickets")?;
    assert_eq!(error.kind(), BuildErrorKind::InvalidPolicy);
    Ok(())
}

async fn send(session: &Client, relay: SocketAddr, path: &str) -> TestResult<()> {
    let response = session
        .get_with_protocol(HttpProtocol::Http3, &format!("https://{relay}{path}"))?
        .send()
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    response.into_body().collect().await?;
    Ok(())
}

/// Serves one request on the next connection, waits until the client read
/// the response, then closes the connection and waits until every server
/// connection has drained.
async fn serve_then_close(
    endpoint: &quinn::Endpoint,
    read: &mut mpsc::UnboundedReceiver<()>,
) -> TestResult<String> {
    let incoming = endpoint.accept().await.ok_or("endpoint closed")?;
    let quic = incoming.await?;
    let mut connection =
        h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(quic.clone())).await?;
    let resolver = connection
        .accept()
        .await?
        .ok_or("connection closed before its request")?;
    let (request, mut stream) = resolver.resolve_request().await?;
    stream
        .send_response(Response::builder().status(StatusCode::OK).body(())?)
        .await?;
    stream.finish().await?;
    read.recv().await.ok_or("client stopped")?;
    expect_no_second_request(&mut connection).await?;
    quic.close(0u32.into(), b"served");
    drop(connection);
    // Once drained, the client has seen the close and cannot reuse it.
    endpoint.wait_idle().await;
    Ok(request.uri().path().to_owned())
}

fn server_config(identity: &TestIdentity, early_data: bool) -> TestResult<quinn::ServerConfig> {
    let certificate = CertificateDer::from(identity.leaf_der().to_vec());
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        identity.private_key_der().to_vec(),
    ));
    let mut tls = rustls::ServerConfig::builder_with_provider(
        rustls::crypto::ring::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .expect("ring supports the default TLS versions")
    .with_no_client_auth()
    .with_single_cert(vec![certificate], private_key)?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    // QUIC permits only 0 or 0xffffffff here (RFC 9001, section 4.6.1).
    tls.max_early_data_size = if early_data { u32::MAX } else { 0 };
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    Ok(quinn::ServerConfig::with_crypto(Arc::new(crypto)))
}

/// Forwards each client socket's datagrams to `server` at once and the
/// server's replies after [`RELAY_DELAY`], one upstream socket per client.
async fn delaying_relay(server: SocketAddr) -> TestResult<(SocketAddr, RelayPeer)> {
    delaying_relay_observed(server, None).await
}

async fn delaying_relay_observed(
    server: SocketAddr,
    observation: Option<Arc<relay_observation::RelayObservation>>,
) -> TestResult<(SocketAddr, RelayPeer)> {
    relay(server, ReplyDelivery::Delayed, observation).await
}

enum ReplyDelivery {
    Delayed,
    Gated(tokio::sync::watch::Receiver<bool>),
}

async fn relay(
    server: SocketAddr,
    delivery: ReplyDelivery,
    observation: Option<Arc<relay_observation::RelayObservation>>,
) -> TestResult<(SocketAddr, RelayPeer)> {
    let front = Arc::new(phantom_testkit::udp::bind_tokio(
        (Ipv4Addr::LOCALHOST, 0).into(),
    )?);
    let address = front.local_addr()?;
    let task = RelayPeer::spawn(|mut stopping| async move {
        let _lifetime = observation
            .as_ref()
            .map(|value| relay_observation::ReadLifetime::front(Arc::clone(value)));
        let mut upstreams: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
        let mut datagram = vec![0; 65_535];
        let mut downstream_tasks = RelayWorkers::new();
        let (outcome, deadline): (TestResult<()>, tokio::time::Instant) = tokio::select! {
            biased;
            outcome = async {
                loop {
                    let (len, client) = tokio::select! {
                        biased;
                        completed = downstream_tasks.completed(), if !downstream_tasks.is_empty() => {
                            completed?;
                            continue;
                        }
                        received = async {
                            match &observation {
                                Some(value) => value.front.recv_from(&front, &mut datagram).await,
                                None => front.recv_from(&mut datagram).await,
                            }
                        } => received?,
                    };
                    let upstream = match upstreams.get(&client) {
                        Some(upstream) => Arc::clone(upstream),
                        None => {
                            let upstream = phantom_testkit::udp::bind_tokio(
                                (Ipv4Addr::LOCALHOST, 0).into(),
                            )?;
                            upstream.connect(server).await?;
                            let upstream = Arc::new(upstream);
                            upstreams.insert(client, Arc::clone(&upstream));
                            let receiver = match &observation {
                                Some(value) if value.observe_receivers.load(Ordering::SeqCst) => {
                                    Some(value.receiver(client)?)
                                }
                                _ => None,
                            };
                            let worker = match &delivery {
                                ReplyDelivery::Delayed => downstream_tasks.spawn(|stopping| {
                                    forward_delayed_observed(
                                        Arc::clone(&upstream),
                                        Arc::clone(&front),
                                        client,
                                        observation.clone(),
                                        receiver.clone(),
                                        stopping,
                                    )
                                }),
                                ReplyDelivery::Gated(open) => downstream_tasks.spawn_operation(
                                    forward_gated_observed(
                                        Arc::clone(&upstream),
                                        Arc::clone(&front),
                                        client,
                                        open.clone(),
                                        observation.clone(),
                                        receiver.clone(),
                                    ),
                                ),
                            };
                            if let Some(receiver) = receiver {
                                receiver.publish(worker.clone())?;
                            }
                            if let Some(value) = &observation {
                                value.publish_worker(worker)?;
                            }

                            upstream
                        }
                    };
                    upstream.send(&datagram[..len]).await?;
                }
            } => (outcome, drain_deadline()),
            stopped = &mut stopping => match stopped {
                Ok(deadline) => (Ok(()), deadline),
                Err(error) => (Err(error.into()), drain_deadline()),
            },
        };

        finish_with_cleanup(outcome, downstream_tasks.finish(deadline).await)
    });

    Ok((address, task))
}

async fn forward_delayed(
    upstream: Arc<UdpSocket>,
    front: Arc<UdpSocket>,
    client: SocketAddr,
) -> TestResult<()> {
    let (stop, stopping) = tokio::sync::oneshot::channel();
    let result = forward_delayed_observed(upstream, front, client, None, None, stopping).await;
    drop(stop);

    result
}

async fn forward_delayed_observed(
    upstream: Arc<UdpSocket>,
    front: Arc<UdpSocket>,
    client: SocketAddr,
    observation: Option<Arc<relay_observation::RelayObservation>>,
    receiver: Option<Arc<relay_observation::ReceiverObservation>>,
    mut stopping: tokio::sync::oneshot::Receiver<tokio::time::Instant>,
) -> TestResult<()> {
    let _lifetime = observation
        .as_ref()
        .map(|value| relay_observation::ReadLifetime::reply(Arc::clone(value)));
    let _receiver_lifetime = receiver.clone().map(relay_observation::ReceiverLifetime);
    let mut datagram = vec![0; 65_535];
    let mut sends = RelayWorkers::new();
    let (outcome, deadline): (TestResult<()>, tokio::time::Instant) = tokio::select! {
        biased;
        outcome = async {
            loop {
                let len = tokio::select! {
                    biased;
                    completed = sends.completed(), if !sends.is_empty() => {
                        completed?;
                        continue;
                    }
                    received = async {
                        match (&receiver, &observation) {
                            (Some(receiver), _) => {
                                receiver.read.recv(&upstream, &mut datagram).await
                            }
                            (None, Some(value)) => value.reply.recv(&upstream, &mut datagram).await,
                            (None, None) => upstream.recv(&mut datagram).await,
                        }
                    } => received?,
                };
                let front = Arc::clone(&front);
                let bytes = datagram[..len].to_vec();
                sends.spawn_operation(async move {
                    tokio::time::sleep(RELAY_DELAY).await;
                    front.send_to(&bytes, client).await?;
                    Ok(())
                });
            }
        } => (outcome, drain_deadline()),
        stopped = &mut stopping => match stopped {
            Ok(deadline) => (Ok(()), deadline),
            Err(error) => (Err(error.into()), drain_deadline()),
        },
    };

    finish_with_cleanup(outcome, sends.finish(deadline).await)
}

/// An HTTP/3 client with session tickets and early data enabled.
fn early_data_client(identity: &TestIdentity) -> TestResult<Client> {
    let base = client_settings();
    let mut quic_tls = base.tls().clone();
    quic_tls.session_tickets = phantom_profile::SessionTickets::enabled(2)?;
    let http3 = Http3ClientSettings::new(
        quic_tls,
        base.quic_transport().clone(),
        base.http3().clone(),
        base.request().clone(),
    );
    let mut tcp_tls = tls_settings();
    tcp_tls.alpn_protocols = vec![Box::from(&b"http/1.1"[..])];
    let client = Client::builder(ClientProfile::new(tcp_tls).with_http3(http3))
        .add_root_certificate_der(identity.root_der.clone())
        .http3_early_data(true)
        .build()?;
    Ok(client)
}

/// With the Chrome 154 recipes and no caller setting, a resumed connection
/// sends a replay-safe `GET` as early data, while a `POST` that opens a
/// resumed connection waits for the handshake, as the captured browsers do.
///
/// A gate holds every server datagram, so no handshake can complete while it
/// is closed. The `GET` must reach the server through the closed gate, so it
/// left in 0-RTT packets; the `POST` must not. The gate also holds the
/// server's SETTINGS, which the recipe's dynamic QPACK policy waits for: the
/// `GET` is encoded with the SETTINGS remembered with the ticket.
#[tokio::test]
async fn resumed_connection_sends_get_early_and_holds_post() -> TestResult<()> {
    bounded(async {
        let identity = TestIdentity::generate()?;
        let endpoint = crate::support::h3::quic_server(
            server_config(&identity, true)?,
            (Ipv4Addr::LOCALHOST, 0).into(),
        )?;
        let (gate, gate_open) = tokio::sync::watch::channel(true);
        let (relay, relay_task) = gated_relay(endpoint.local_addr()?, gate_open).await?;
        let mut request_peer = None;
        let mut server_peer = None;
        let mut retained_client = None;
        let outcome: TestResult<()> = async {
            let (arrived_tx, mut arrived) = mpsc::unbounded_channel();
            let (read_tx, mut read) = mpsc::unbounded_channel::<()>();
            let (closed_tx, mut closed) = mpsc::unbounded_channel::<()>();
            let server_gate = gate.subscribe();
            server_peer = Some(ConnectionPeer::spawn(async move {
                for _ in 0..3 {
                    let mut connecting =
                        endpoint.accept().await.ok_or("endpoint closed")?.accept()?;
                    // The client's transport parameters, which set how many
                    // streams the server may open, arrive with its ClientHello.
                    connecting.handshake_data().await?;
                    // Serving before the handshake completes (0.5-RTT) lets the
                    // server read early data while the gate holds its replies.
                    let quic = match connecting.into_0rtt() {
                        Ok((connection, _accepted)) => connection,
                        Err(connecting) => connecting.await?,
                    };
                    let mut connection = h3::server::Connection::<_, Bytes>::new(
                        h3_quinn::Connection::new(quic.clone()),
                    )
                    .await?;
                    let resolver = connection
                        .accept()
                        .await?
                        .ok_or("connection closed before its request")?;
                    let (request, mut stream) = resolver.resolve_request().await?;
                    // Whether the client could have completed its handshake.
                    let gate_was_open = *server_gate.borrow();
                    let _ = arrived_tx.send((request.uri().path().to_owned(), gate_was_open));
                    while stream.recv_data().await?.is_some() {}
                    stream
                        .send_response(Response::builder().status(StatusCode::OK).body(())?)
                        .await?;
                    stream.finish().await?;
                    read.recv().await.ok_or("client stopped")?;
                    quic.close(0u32.into(), b"served");
                    drop(connection);
                    // Once drained, the client has seen the close and cannot
                    // reuse the connection.
                    endpoint.wait_idle().await;
                    let _ = closed_tx.send(());
                }
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
            }));

            let client = Client::builder(chrome_profile())
                .add_root_certificate_der(identity.root_der.clone())
                .build()?;
            retained_client = Some(client.clone());
            let subscriber = OutcomeSubscriber::default();

            // A full handshake learns a ticket that permits early data.
            send_with(client.clone(), Method::GET, relay, "/first")
                .with_subscriber(subscriber.dispatch())
                .await?;
            read_tx.send(())?;
            assert_eq!(arrived.recv().await, Some(("/first".to_owned(), true)));
            closed.recv().await.ok_or("server stopped")?;

            for (method, path, early) in [
                (Method::GET, "/early", true),
                (Method::POST, "/post", false),
            ] {
                gate.send_replace(false);
                request_peer = Some(ConnectionPeer::spawn(
                    send_with(client.clone(), method, relay, path)
                        .with_subscriber(subscriber.dispatch()),
                ));
                if early {
                    assert_eq!(arrived.recv().await, Some((path.to_owned(), false)));
                    gate.send_replace(true);
                } else {
                    tokio::time::sleep(RELAY_DELAY * 2).await;
                    assert!(
                        arrived.try_recv().is_err(),
                        "{path} arrived before the handshake"
                    );
                    gate.send_replace(true);
                    assert_eq!(arrived.recv().await, Some((path.to_owned(), true)));
                }
                request_peer
                    .take()
                    .ok_or("request owner missing")?
                    .await??;
                read_tx.send(())?;
                closed.recv().await.ok_or("server stopped")?;
            }

            // The POST's connection offered early data and waited for it to settle.
            assert_eq!(
                subscriber.early_data_for("http3.response_head"),
                ["none", "sent", "after_handshake"]
            );
            server_peer.take().ok_or("server owner missing")?.await??;
            drop(client);
            Ok(())
        }
        .await;
        let cleanup = finish_with_cleanup(
            stop_fixture_peer(request_peer).await,
            stop_fixture_peer(server_peer).await,
        );
        let cleanup = finish_with_cleanup(cleanup, stop_relay(relay_task).await);
        drop(retained_client);

        finish_with_cleanup(outcome, cleanup)
    })
    .await
}

/// A raced Alt-Svc alternative offers early data like any other new
/// connection. Chromium's QUIC job completes once 0-RTT keys are set unless
/// QUIC to the origin was recently broken, so its request can leave in 0-RTT
/// packets. Once a raced connection has issued a ticket, the next race
/// resumes, wins before its handshake completes, and sends its `GET` as
/// early data: the `GET` reaches the alternative while every server datagram
/// is held.
#[tokio::test]
async fn a_raced_alternative_sends_a_replay_safe_request_as_early_data() -> TestResult<()> {
    bounded(async {
        let identity =
            TestIdentity::generate_for_ip_and_dns(IpAddr::V4(Ipv4Addr::LOCALHOST), "localhost")?;
        let endpoint = crate::support::h3::quic_server(
            server_config(&identity, true)?,
            (Ipv4Addr::LOCALHOST, 0).into(),
        )?;
        let (gate, gate_open) = tokio::sync::watch::channel(true);
        let (relay, relay_task) = gated_relay(endpoint.local_addr()?, gate_open).await?;
        let mut request_peer = None;
        let mut server_peer = None;
        let mut retained_client = None;
        let outcome: TestResult<()> = async {
            let (arrived_tx, mut arrived) = mpsc::unbounded_channel();
            let (read_tx, mut read) = mpsc::unbounded_channel::<()>();
            let (closed_tx, mut closed) = mpsc::unbounded_channel::<()>();
            let server_gate = gate.subscribe();
            server_peer = Some(ConnectionPeer::spawn(async move {
                for _ in 0..2 {
                    let mut connecting =
                        endpoint.accept().await.ok_or("endpoint closed")?.accept()?;
                    connecting.handshake_data().await?;
                    let quic = match connecting.into_0rtt() {
                        Ok((connection, _accepted)) => connection,
                        Err(connecting) => connecting.await?,
                    };
                    let mut connection = h3::server::Connection::<_, Bytes>::new(
                        h3_quinn::Connection::new(quic.clone()),
                    )
                    .await?;
                    let resolver = connection
                        .accept()
                        .await?
                        .ok_or("connection closed before its request")?;
                    let (request, mut stream) = resolver.resolve_request().await?;
                    let gate_was_open = *server_gate.borrow();
                    let _ = arrived_tx.send((request.uri().path().to_owned(), gate_was_open));
                    stream
                        .send_response(Response::builder().status(StatusCode::OK).body(())?)
                        .await?;
                    stream.finish().await?;
                    read.recv().await.ok_or("client stopped")?;
                    quic.close(0u32.into(), b"served");
                    drop(connection);
                    endpoint.wait_idle().await;
                    let _ = closed_tx.send(());
                }
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
            }));

            // The origin accepts TCP but never answers; the race gives it no
            // chance, because the alternative wins well before the delay.
            let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let origin_url = format!("https://localhost:{}", origin.local_addr()?.port());
            let backoff =
                AltSvcBrokenBackoff::new(Duration::from_secs(60), Duration::from_secs(600))?;
            let client = Client::builder(chrome_profile().with_http2(chrome::v154_http2()))
                .add_root_certificate_der(identity.root_der.clone())
                .alt_svc(NonZeroUsize::new(8).ok_or("zero Alt-Svc capacity")?)
                .alt_svc_policy(AltSvcPolicy::race(AltSvcRace::new(
                    Duration::from_secs(10),
                    backoff,
                )))
                .build()?;
            retained_client = Some(client.clone());
            client.import_alt_svc(&AltSvcSnapshot::new(vec![AltSvcSnapshotEntry::new(
                origin_url.clone(),
                "127.0.0.1",
                relay.port(),
                SystemTime::now() + Duration::from_secs(3600),
            )]))?;
            let subscriber = OutcomeSubscriber::default();

            for (path, early) in [("/first", false), ("/raced", true)] {
                gate.send_replace(!early);
                request_peer = Some(ConnectionPeer::spawn({
                    let client = client.clone();
                    let url = format!("{origin_url}{path}");
                    async move {
                        let response = client.get(&url)?.send().await?;
                        let protocol = response
                            .extensions()
                            .get::<ResponseInfo>()
                            .map(ResponseInfo::protocol);
                        response.into_body().collect().await?;
                        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(protocol)
                    }
                    .with_subscriber(subscriber.dispatch())
                }));
                assert_eq!(arrived.recv().await, Some((path.to_owned(), !early)));
                gate.send_replace(true);
                assert_eq!(
                    request_peer
                        .take()
                        .ok_or("request owner missing")?
                        .await??,
                    Some(HttpProtocol::Http3)
                );
                read_tx.send(())?;
                closed.recv().await.ok_or("server stopped")?;
            }
            assert_eq!(
                subscriber.early_data_for("http3.response_head"),
                ["none", "sent"]
            );

            server_peer.take().ok_or("server owner missing")?.await??;
            drop((client, origin));
            Ok(())
        }
        .await;
        let cleanup = finish_with_cleanup(
            stop_fixture_peer(request_peer).await,
            stop_fixture_peer(server_peer).await,
        );
        let cleanup = finish_with_cleanup(cleanup, stop_relay(relay_task).await);
        drop(retained_client);

        finish_with_cleanup(outcome, cleanup)
    })
    .await
}

/// A raced alternative that won on early data and then fails its handshake
/// does not fail the request. As Chromium restarts a transaction that failed
/// with `ERR_QUIC_HANDSHAKE_FAILED` and marks QUIC to the origin recently
/// broken, the request is raced again without early data; the alternative's
/// full handshake fails too, so the origin carries the request and the
/// alternative is marked broken.
#[tokio::test]
async fn a_raced_alternative_whose_early_handshake_fails_falls_back_to_the_origin() -> TestResult<()>
{
    use http3_upgrade_support::{AlternativeBehavior, Http3UpgradeFixture, PlannedResponse};

    bounded(async {
        let identity =
            TestIdentity::generate_for_ip_and_dns(IpAddr::V4(Ipv4Addr::LOCALHOST), "localhost")?;
        let untrusted = TestIdentity::generate()?;
        let origin = Http3UpgradeFixture::spawn(
            &identity,
            "localhost",
            http3_upgrade_support::UpgradeScript::new(
                [
                    PlannedResponse::new(StatusCode::OK).body("origin"),
                    PlannedResponse::new(StatusCode::OK).body("origin"),
                ],
                AlternativeBehavior::responses(Vec::<PlannedResponse>::new()),
            ),
        )
        .await?;
        let endpoint = crate::support::h3::quic_server(
            server_config(&identity, true)?,
            (Ipv4Addr::LOCALHOST, 0).into(),
        )?;
        let alternative_port = endpoint.local_addr()?.port();
        let (read_tx, mut read) = mpsc::unbounded_channel::<()>();
        let (closed_tx, closed) = tokio::sync::oneshot::channel::<()>();
        let attempts = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&attempts);
        let untrusted_config = server_config(&untrusted, true)?;
        let server = tokio::spawn(async move {
            // The first raced connection makes a full handshake and issues a
            // ticket; every later one presents a certificate the client does
            // not trust, so its handshake fails.
            serve_then_close(&endpoint, &mut read).await?;
            endpoint.set_server_config(Some(untrusted_config));
            let _ = closed_tx.send(());
            while let Some(connecting) = endpoint.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let _ = connecting.await;
                });
            }
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        });

        let profile = ClientProfile::new(tls_settings())
            .with_http2(chrome::v154_http2())
            .with_http3(Http3ClientSettings::new(
                chrome::v154_quic_tls(),
                chrome::v154_quic(),
                chrome::v154_http3(),
                chrome::v154_http3_request(),
            ));
        let backoff = AltSvcBrokenBackoff::new(Duration::from_secs(60), Duration::from_secs(600))?;
        let client = Client::builder(profile)
            .add_root_certificate_der(identity.root_der.clone())
            .alt_svc(NonZeroUsize::new(8).ok_or("zero Alt-Svc capacity")?)
            .alt_svc_policy(AltSvcPolicy::race(AltSvcRace::new(
                Duration::from_secs(10),
                backoff,
            )))
            .build()?;
        client.import_alt_svc(&AltSvcSnapshot::new(vec![AltSvcSnapshotEntry::new(
            format!("https://localhost:{}", origin.origin_address().port()),
            "127.0.0.1",
            alternative_port,
            SystemTime::now() + Duration::from_secs(3600),
        )]))?;
        let subscriber = OutcomeSubscriber::default();

        let get = |path: &'static str| {
            let client = client.clone();
            let url = origin.origin_url(path);
            async move {
                let response = client.get(&url)?.send().await?;
                let protocol = response
                    .extensions()
                    .get::<ResponseInfo>()
                    .map(ResponseInfo::protocol);
                let body = response.into_body().collect().await?.to_bytes();
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>((protocol, body))
            }
        };
        let (protocol, _) = get("/first").with_subscriber(subscriber.dispatch()).await?;
        assert_eq!(protocol, Some(HttpProtocol::Http3));
        read_tx.send(())?;
        // The server closes the connection once the ticket and the SETTINGS
        // stored with it have arrived.
        closed.await?;

        let (protocol, body) = get("/raced").with_subscriber(subscriber.dispatch()).await?;
        assert_ne!(protocol, Some(HttpProtocol::Http3));
        assert_eq!(body, "origin");
        // The resumed attempt sent its request as early data. The raced
        // setup that followed offered none: it presented the server's
        // second ticket, failed, and repeated once with a full handshake,
        // which failed too.
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        assert_eq!(
            subscriber.early_data_for("http3.response_head"),
            ["none", "sent"]
        );

        // The alternative is broken now, so the next request goes to the
        // origin without another QUIC attempt.
        let (protocol, body) = get("/after").await?;
        assert_ne!(protocol, Some(HttpProtocol::Http3));
        assert_eq!(body, "origin");
        assert_eq!(attempts.load(Ordering::SeqCst), 3);

        drop(client);
        let observed = origin.finish().await?;
        assert_eq!(observed.origin_request_count, 2);
        server.abort();
        Ok(())
    })
    .await
}

/// `http3_early_data(false)` overrides the recipe: a resumed connection
/// sends no early data.
#[tokio::test]
async fn a_caller_can_turn_off_the_recipe_early_data() -> TestResult<()> {
    bounded(async {
        let identity = TestIdentity::generate()?;
        let endpoint = crate::support::h3::quic_server(
            server_config(&identity, true)?,
            (Ipv4Addr::LOCALHOST, 0).into(),
        )?;
        let (relay, relay_task) = delaying_relay(endpoint.local_addr()?).await?;
        let mut server_peer = None;
        let mut retained_client = None;
        let outcome: TestResult<()> = async {
            let (served_tx, mut served) = mpsc::unbounded_channel();
            let (read_tx, mut read) = mpsc::unbounded_channel::<()>();
            server_peer = Some(ConnectionPeer::spawn(async move {
                for _ in 0..2 {
                    let path = serve_then_close(&endpoint, &mut read).await?;
                    let _ = served_tx.send(path);
                }
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
            }));

            let client = Client::builder(chrome_profile())
                .add_root_certificate_der(identity.root_der.clone())
                .http3_early_data(false)
                .build()?;
            retained_client = Some(client.clone());
            let subscriber = OutcomeSubscriber::default();
            for path in ["/first", "/resumed"] {
                send(&client, relay, path)
                    .with_subscriber(subscriber.dispatch())
                    .await?;
                read_tx.send(())?;
                assert_eq!(served.recv().await.ok_or("server stopped")?, path);
            }
            assert_eq!(
                subscriber.early_data_for("http3.response_head"),
                ["none", "none"]
            );

            server_peer.take().ok_or("server owner missing")?.await??;
            drop(client);
            Ok(())
        }
        .await;
        let cleanup = finish_with_cleanup(
            stop_fixture_peer(server_peer).await,
            stop_relay(relay_task).await,
        );
        drop(retained_client);

        finish_with_cleanup(outcome, cleanup)
    })
    .await
}

/// The named Chrome 154 recipes, with HTTP/3.
fn chrome_profile() -> ClientProfile {
    ClientProfile::new(chrome::v154_tcp_tls()).with_http3(Http3ClientSettings::new(
        chrome::v154_quic_tls(),
        chrome::v154_quic(),
        chrome::v154_http3(),
        chrome::v154_http3_request(),
    ))
}

async fn send_with(
    client: Client,
    method: Method,
    relay: SocketAddr,
    path: &'static str,
) -> TestResult<()> {
    let request = client.request_with_protocol(
        HttpProtocol::Http3,
        method.clone(),
        &format!("https://{relay}{path}"),
    )?;
    let request = if method == Method::POST {
        request.body(Bytes::from_static(b"not replay-safe"))
    } else {
        request
    };
    let response = request.send().await?;
    assert_eq!(response.status(), StatusCode::OK);
    response.into_body().collect().await?;
    Ok(())
}

/// Forwards client datagrams to `server` at once, and server datagrams only
/// while `open` holds `true`; datagrams held while it is `false` follow in
/// order once it opens.
pub(super) async fn gated_relay(
    server: SocketAddr,
    open: tokio::sync::watch::Receiver<bool>,
) -> TestResult<(SocketAddr, RelayPeer)> {
    gated_relay_observed(server, open, None).await
}

async fn gated_relay_observed(
    server: SocketAddr,
    open: tokio::sync::watch::Receiver<bool>,
    observation: Option<Arc<relay_observation::RelayObservation>>,
) -> TestResult<(SocketAddr, RelayPeer)> {
    relay(server, ReplyDelivery::Gated(open), observation).await
}

async fn forward_gated_observed(
    upstream: Arc<UdpSocket>,
    front: Arc<UdpSocket>,
    client: SocketAddr,
    mut open: tokio::sync::watch::Receiver<bool>,
    observation: Option<Arc<relay_observation::RelayObservation>>,
    receiver: Option<Arc<relay_observation::ReceiverObservation>>,
) -> TestResult<()> {
    let _lifetime = observation
        .as_ref()
        .map(|value| relay_observation::ReadLifetime::reply(Arc::clone(value)));
    let _receiver_lifetime = receiver.clone().map(relay_observation::ReceiverLifetime);
    let mut held = std::collections::VecDeque::new();
    let mut datagram = vec![0; 65_535];
    loop {
        tokio::select! {
            received = async {
                match (&receiver, &observation) {
                    (Some(receiver), _) => receiver.read.recv(&upstream, &mut datagram).await,
                    (None, Some(value)) => value.reply.recv(&upstream, &mut datagram).await,
                    (None, None) => upstream.recv(&mut datagram).await,
                }
            } => {
                let len = received?;
                held.push_back(datagram[..len].to_vec());
            }
            changed = open.changed() => {
                if changed.is_err() {
                    return Ok(());
                }
            }
        }

        if *open.borrow() {
            while let Some(bytes) = held.pop_front() {
                front.send_to(&bytes, client).await?;
            }
        }
    }
}

/// A `POST` that opens a resumed connection offers early data but waits for
/// the handshake. When the server rejects the early data, the `POST` is sent
/// once, with its whole body, on the same connection.
#[tokio::test]
async fn rejected_early_data_resends_a_post_with_its_body() -> TestResult<()> {
    bounded(async {
        let identity = TestIdentity::generate()?;
        let endpoint = crate::support::h3::quic_server(
            server_config(&identity, true)?,
            (Ipv4Addr::LOCALHOST, 0).into(),
        )?;
        let address = endpoint.local_addr()?;
        let (served_tx, mut served) = mpsc::unbounded_channel();
        let (read_tx, mut read) = mpsc::unbounded_channel::<()>();
        let declining = server_config(&identity, false)?;
        let server = tokio::spawn(async move {
            let first = serve_body_then_close(&endpoint, &mut read).await?;
            let _ = served_tx.send(first);
            // The server now declines early data, as after a key rotation.
            endpoint.set_server_config(Some(declining));
            let resent = serve_body_then_close(&endpoint, &mut read).await?;
            let _ = served_tx.send(resent);
            expect_no_connection(&endpoint).await
        });

        let client = Client::builder(chrome_profile())
            .add_root_certificate_der(identity.root_der.clone())
            .build()?;
        send(&client, address, "/first").await?;
        read_tx.send(())?;
        assert_eq!(
            served.recv().await.ok_or("server stopped")?,
            ("/first".to_owned(), Vec::new())
        );

        let body = b"a body that must arrive whole".to_vec();
        let response = client
            .request_with_protocol(
                HttpProtocol::Http3,
                Method::POST,
                &format!("https://{address}/post"),
            )?
            .body(Bytes::from(body.clone()))
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        response.into_body().collect().await?;
        read_tx.send(())?;
        assert_eq!(
            served.recv().await.ok_or("server stopped")?,
            ("/post".to_owned(), body)
        );

        server.await??;
        Ok(())
    })
    .await
}

/// A resumed connection whose handshake fails after it sent early data fails
/// the request that is waiting on it, without a second connection.
#[tokio::test]
async fn failed_early_data_handshake_is_an_error_without_a_second_connection() -> TestResult<()> {
    bounded(async {
        let identity = TestIdentity::generate()?;
        let untrusted = TestIdentity::generate()?;
        let endpoint = crate::support::h3::quic_server(
            server_config(&identity, true)?,
            (Ipv4Addr::LOCALHOST, 0).into(),
        )?;
        let address = endpoint.local_addr()?;
        let (read_tx, mut read) = mpsc::unbounded_channel::<()>();
        let (learned_tx, learned) = tokio::sync::oneshot::channel();
        let incoming = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&incoming);
        let untrusted_config = server_config(&untrusted, true)?;
        let server = tokio::spawn(async move {
            serve_body_then_close(&endpoint, &mut read).await?;
            // A certificate the client does not trust fails the next
            // handshake after the client has sent its early data.
            endpoint.set_server_config(Some(untrusted_config));
            let _ = learned_tx.send(());
            while let Some(connecting) = endpoint.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let _ = connecting.await;
                });
            }
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        });

        let client = Client::builder(chrome_profile())
            .add_root_certificate_der(identity.root_der.clone())
            .build()?;
        send(&client, address, "/first").await?;
        read_tx.send(())?;
        learned.await?;

        let error = match client
            .request_with_protocol(
                HttpProtocol::Http3,
                Method::POST,
                &format!("https://{address}/post"),
            )?
            .body(Bytes::from_static(b"body"))
            .send()
            .await
        {
            Ok(_) => return Err("a failed handshake produced a response".into()),
            Err(error) => error,
        };
        assert_ne!(error.kind(), RequestErrorKind::Timeout);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(incoming.load(Ordering::SeqCst), 1);

        server.abort();
        Ok(())
    })
    .await
}

/// The connect timeout bounds a request waiting for its connection's early
/// data to be answered.
#[tokio::test]
async fn connect_timeout_bounds_the_wait_for_early_data() -> TestResult<()> {
    bounded(async {
        let identity = TestIdentity::generate()?;
        let endpoint = crate::support::h3::quic_server(
            server_config(&identity, true)?,
            (Ipv4Addr::LOCALHOST, 0).into(),
        )?;
        let (gate, gate_open) = tokio::sync::watch::channel(true);
        let (relay, relay_task) = gated_relay(endpoint.local_addr()?, gate_open).await?;
        let mut server_peer = None;
        let mut retained_client = None;
        let outcome: TestResult<()> = async {
            let (read_tx, mut read) = mpsc::unbounded_channel::<()>();
            let (learned_tx, learned) = tokio::sync::oneshot::channel();
            server_peer = Some(ConnectionPeer::spawn(async move {
                serve_body_then_close(&endpoint, &mut read).await?;
                let _ = learned_tx.send(());
                while let Some(connecting) = endpoint.accept().await {
                    tokio::spawn(async move {
                        let _ = connecting.await;
                    });
                }
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
            }));

            let client = Client::builder(chrome_profile())
                .add_root_certificate_der(identity.root_der.clone())
                .build()?;
            retained_client = Some(client.clone());
            send(&client, relay, "/first").await?;
            read_tx.send(())?;
            learned.await?;

            // The gate holds the server's replies, so the handshake cannot end.
            gate.send_replace(false);
            let error = match client
                .request_with_protocol(
                    HttpProtocol::Http3,
                    Method::POST,
                    &format!("https://{relay}/post"),
                )?
                .body(Bytes::from_static(b"body"))
                .timeouts(
                    RequestTimeoutOverrides::disabled()
                        .connect(TimeoutOverride::Limit(Duration::from_millis(400))),
                )
                .send()
                .await
            {
                Ok(_) => return Err("a held handshake produced a response".into()),
                Err(error) => error,
            };
            assert_eq!(error.kind(), RequestErrorKind::Timeout);
            assert_eq!(error.timeout_phase(), Some(TimeoutPhase::Connect));

            gate.send_replace(true);
            Ok(())
        }
        .await;
        let cleanup = finish_with_cleanup(
            stop_fixture_peer(server_peer).await,
            stop_relay(relay_task).await,
        );
        drop(retained_client);

        finish_with_cleanup(outcome, cleanup)
    })
    .await
}

/// Concurrent requests to a resumed origin share the connection whose early
/// data is still unanswered, as Chrome 154 put its six concurrent fetches on
/// one resumed connection, instead of each opening a connection.
#[tokio::test]
async fn concurrent_requests_share_one_resumed_connection() -> TestResult<()> {
    bounded(async {
        let identity = TestIdentity::generate()?;
        let endpoint = crate::support::h3::quic_server(
            server_config(&identity, true)?,
            (Ipv4Addr::LOCALHOST, 0).into(),
        )?;
        let (relay, relay_task) = delaying_relay(endpoint.local_addr()?).await?;
        let mut requests = Vec::new();
        let mut server_peer = None;
        let mut retained_client = None;
        let outcome: TestResult<()> = async {
            let (read_tx, mut read) = mpsc::unbounded_channel::<()>();
            let (learned_tx, learned) = tokio::sync::oneshot::channel();
            let connections = Arc::new(AtomicUsize::new(0));
            let counted = Arc::clone(&connections);
            server_peer = Some(ConnectionPeer::spawn(async move {
                serve_body_then_close(&endpoint, &mut read).await?;
                let _ = learned_tx.send(());
                while let Some(connecting) = endpoint.accept().await {
                    counted.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(serve_every_request(connecting));
                }
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
            }));

            let client = Client::builder(chrome_profile())
                .add_root_certificate_der(identity.root_der.clone())
                .build()?;
            retained_client = Some(client.clone());
            send(&client, relay, "/first").await?;
            read_tx.send(())?;
            learned.await?;

            for method in [
                Method::GET,
                Method::HEAD,
                Method::OPTIONS,
                Method::POST,
                Method::PUT,
                Method::DELETE,
            ] {
                requests.push(ConnectionPeer::spawn(send_with(
                    client.clone(),
                    method,
                    relay,
                    "/concurrent",
                )));
            }
            while !requests.is_empty() {
                let result = (&mut requests[0]).await;
                drop(requests.remove(0));
                result??;
            }
            assert_eq!(connections.load(Ordering::SeqCst), 1);

            Ok(())
        }
        .await;
        let mut request_cleanup = Ok(());
        for request in requests {
            request_cleanup =
                finish_with_cleanup(request_cleanup, stop_fixture_peer(Some(request)).await);
        }
        let cleanup = finish_with_cleanup(request_cleanup, stop_fixture_peer(server_peer).await);
        let cleanup = finish_with_cleanup(cleanup, stop_relay(relay_task).await);
        drop(retained_client);

        finish_with_cleanup(outcome, cleanup)
    })
    .await
}

/// Serves every request on one connection with `200`, concurrently.
async fn serve_every_request(connecting: quinn::Incoming) {
    let Ok(quic) = connecting.await else {
        return;
    };
    let Ok(mut connection) =
        h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(quic)).await
    else {
        return;
    };
    while let Ok(Some(resolver)) = connection.accept().await {
        tokio::spawn(async move {
            let Ok((_, mut stream)) = resolver.resolve_request().await else {
                return;
            };
            while let Ok(Some(_)) = stream.recv_data().await {}
            let Ok(response) = Response::builder().status(StatusCode::OK).body(()) else {
                return;
            };
            if stream.send_response(response).await.is_ok() {
                let _ = stream.finish().await;
            }
        });
    }
}

/// Serves one request on the next connection, returning its path and body,
/// then closes the connection as [`serve_then_close`] does.
async fn serve_body_then_close(
    endpoint: &quinn::Endpoint,
    read: &mut mpsc::UnboundedReceiver<()>,
) -> TestResult<(String, Vec<u8>)> {
    let incoming = endpoint.accept().await.ok_or("endpoint closed")?;
    let quic = incoming.await?;
    let mut connection =
        h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(quic.clone())).await?;
    let resolver = connection
        .accept()
        .await?
        .ok_or("connection closed before its request")?;
    let (request, mut stream) = resolver.resolve_request().await?;
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await? {
        while chunk.has_remaining() {
            let bytes = chunk.chunk();
            body.extend_from_slice(bytes);
            let len = bytes.len();
            chunk.advance(len);
        }
    }
    stream
        .send_response(Response::builder().status(StatusCode::OK).body(())?)
        .await?;
    stream.finish().await?;
    read.recv().await.ok_or("client stopped")?;
    expect_no_second_request(&mut connection).await?;
    quic.close(0u32.into(), b"served");
    drop(connection);
    endpoint.wait_idle().await;
    Ok((request.uri().path().to_owned(), body))
}

/// Observes at most 300 ms for another request stream. A quiet window or an
/// explicit clean HTTP/3 close passes; protocol and transport failures do not.
async fn expect_no_second_request(
    connection: &mut h3::server::Connection<h3_quinn::Connection, Bytes>,
) -> TestResult<()> {
    match timeout(Duration::from_millis(300), connection.accept()).await {
        Ok(Ok(Some(_))) => Err("a second request arrived on the connection".into()),
        Ok(Ok(None)) | Err(_) => Ok(()),
        Ok(Err(error)) if error.is_h3_no_error() => Ok(()),
        Ok(Err(error)) => Err(error.into()),
    }
}

/// Fails if the client opens another connection within one second.
async fn expect_no_connection(
    endpoint: &quinn::Endpoint,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    match timeout(Duration::from_secs(1), endpoint.accept()).await {
        Ok(Some(_)) => Err("the client opened a second connection".into()),
        Ok(None) | Err(_) => Ok(()),
    }
}

async fn bounded<F>(future: F) -> TestResult<()>
where
    F: Future<Output = TestResult<()>>,
{
    timeout(TEST_TIMEOUT, future)
        .await
        .map_err(|_| "HTTP/3 early-data test exceeded its deadline")?
}

/// Holds the handshake's server replies until the request stream opens as
/// early data, then returns every send observed for this one request.
async fn send_before_opening_reply_gate(
    session: &Client,
    relay: SocketAddr,
    path: &str,
    gate: &tokio::sync::watch::Sender<bool>,
) -> TestResult<Vec<String>> {
    gate.send_replace(false);
    let subscriber = OutcomeSubscriber::default();
    let request = send(session, relay, path).with_subscriber(subscriber.dispatch());
    tokio::pin!(request);

    tokio::select! {
        result = &mut request => {
            result?;
            return Err("a request completed through a closed server reply gate".into());
        }
        () = async {
            while subscriber.early_data_for("http3.response_head").is_empty() {
                tokio::task::yield_now().await;
            }
        } => {}
    }
    assert_eq!(subscriber.early_data_for("http3.response_head"), ["sent"]);

    gate.send_replace(true);
    request.await?;
    Ok(subscriber.early_data_for("http3.response_head"))
}

async fn stop_relay(mut task: RelayPeer) -> TestResult<()> {
    task.stop().await
}

mod absence_controls;
mod relay_completion;
mod relay_controls;
mod rtt;

pub(super) mod relay_observation;
pub(super) mod relay_outcomes;
pub(super) mod relay_peer;
