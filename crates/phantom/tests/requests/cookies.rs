//! Public cookie-session integration tests.

use std::{
    error::Error,
    fmt,
    future::Future,
    io,
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroUsize,
    pin::Pin,
    time::Duration,
};

use btls::{
    pkey::PKey,
    ssl::{AlpnError, Ssl, SslAcceptor, SslMethod, select_next_proto},
    x509::X509,
};
use bytes::Bytes;
use http::{HeaderMap, Request, Response, StatusCode, header::COOKIE, header::SET_COOKIE};
use http_body_util::BodyExt;
use phantom::{
    Client, ClientBuilder, HttpProtocol, HttpProxy, RedirectPolicy, RequestHeader, Route,
    profile::{
        ClientProfile, CookiePlacement,
        browser::{chrome, firefox},
    },
};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use tokio::{
    io::{AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinHandle,
    time::timeout,
};
use tokio_btls::SslStream;

use crate::support::h3 as h3_support;
use crate::support::tls as tls_support;
use crate::support::tunnel_proxy::{ConnectionPeer, finish_with_cleanup};
use h3_support::{accept_request, client_settings, server_endpoint};
use tls_support::{H1_ALPN, H2_ALPN, TestIdentity, TestResult, read_head, tls_settings};

mod deadline_contract;
mod redirect_drivers;
mod task_ownership;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);
const LEARNED_COOKIES: [&str; 2] = ["root=one; Path=/", "deep=two; Path=/next"];
/// The jar's cookies in request order, one field each on HTTP/2 and HTTP/3,
/// where the Chromium recipes split the `cookie` field.
const ORDERED_COOKIE_CRUMBS: [&str; 2] = ["deep=two", "root=one"];
const ORDERED_HTTP1_COOKIE_FIELD: &str = "Cookie: deep=two; root=one";

#[derive(Debug)]
struct CookieDeadline {
    source: tokio::time::error::Elapsed,
}

impl fmt::Display for CookieDeadline {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("cookie integration test exceeded its deadline")
    }
}

impl Error for CookieDeadline {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.source)
    }
}

#[tokio::test]
async fn redirect_learns_cookie_and_strips_caller_credentials_across_ports() -> TestResult<()> {
    let mut server = None;
    let mut client = None;

    let result = bounded(async {
        let identity = TestIdentity::generate()?;
        let first_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let first_address = first_listener.local_addr()?;
        let second_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let second_address = second_listener.local_addr()?;
        let first_acceptor = identity.acceptor(H2_ALPN)?;
        let second_acceptor = identity.acceptor(H2_ALPN)?;
        let (client_done, wait_for_client) = oneshot::channel();
        server = Some(ConnectionPeer::from_task(spawn_cookie_redirect_peer(
            first_listener,
            first_acceptor,
            second_listener,
            second_acceptor,
            second_address,
            wait_for_client,
            None,
        )));

        client = Some(
            cookie_client_builder(&identity)
                .cookies()
                .redirect_policy(RedirectPolicy::limited(NonZeroUsize::MIN))
                .build()?,
        );
        let session = client.as_ref().ok_or("cookie client owner missing")?;
        let response = session
            .get_with_protocol(
                HttpProtocol::Http2,
                &format!("https://{first_address}/start"),
            )?
            .headers(vec![
                RequestHeader::new("cookie", "manual=first").sensitive(),
                RequestHeader::new("authorization", "secret").sensitive(),
                RequestHeader::new("proxy-authorization", "proxy").sensitive(),
                RequestHeader::new("cookie2", "legacy").sensitive(),
            ])
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        response.into_body().collect().await?;
        client_done
            .send(())
            .map_err(|_| "redirect server stopped before client completion")?;
        drop(client.take());
        join_cookie_peer(&mut server).await?;
        Ok(())
    })
    .await;

    let server_stop = stop_cookie_peer(server).await;
    drop(client);
    finish_with_cleanup(result, server_stop)
}

#[tokio::test]
async fn http1_cookies_share_the_canonical_host_key() -> TestResult<()> {
    let mut server = None;
    let mut client = None;

    let result = bounded(async {
        let identity = TestIdentity::generate()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let acceptor = identity.acceptor(H1_ALPN)?;
        server = Some(ConnectionPeer::from_task(spawn_canonical_cookie_peer(
            listener, acceptor, None,
        )));

        client = Some(cookie_client_builder(&identity).cookies().build()?);
        let session = client.as_ref().ok_or("cookie client owner missing")?;
        send_and_drain(
            session,
            HttpProtocol::Http1,
            &format!("https://１２７．０．０．１:{}/seed", address.port()),
        )
        .await?;
        send_and_drain(
            session,
            HttpProtocol::Http1,
            &format!("https://{address}/next/page"),
        )
        .await?;

        let requests = join_cookie_peer(&mut server).await?;
        assert_http1_cookie_fields(&requests[0], &[])?;
        assert_http1_cookie_fields(&requests[1], &[ORDERED_HTTP1_COOKIE_FIELD])?;
        Ok(())
    })
    .await;

    let server_stop = stop_cookie_peer(server).await;
    drop(client);
    finish_with_cleanup(result, server_stop)
}

#[tokio::test]
async fn http2_learns_repeated_set_cookie_and_emits_one_field_per_cookie_in_order() -> TestResult<()>
{
    let mut server = None;
    let mut client = None;

    let result = bounded(async {
        let identity = TestIdentity::generate()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let acceptor = identity.acceptor(H2_ALPN)?;
        server = Some(ConnectionPeer::from_task(tokio::spawn(async move {
            let stream = accept_tls(&listener, &acceptor).await?;
            let mut connection = ::http2::server::handshake(stream).await?;

            let mut first = accept_http2(&mut connection).await?;
            assert_cookie_fields(first.0.headers(), &[])?;
            first
                .1
                .send_response(response_with_cookies(&LEARNED_COOKIES)?, true)?;

            let mut second = accept_http2(&mut connection).await?;
            let observed = cookie_fields(second.0.headers())?;
            second
                .1
                .send_response(Response::builder().status(204).body(())?, true)?;
            drop(first);
            drop(second);
            std::future::poll_fn(|context| connection.poll_closed(context)).await?;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(observed)
        })));

        client = Some(cookie_client_builder(&identity).cookies().build()?);
        let session = client.as_ref().ok_or("cookie client owner missing")?;
        send_and_drain(
            session,
            HttpProtocol::Http2,
            &format!("https://{address}/seed"),
        )
        .await?;
        send_and_drain(
            session,
            HttpProtocol::Http2,
            &format!("https://{address}/next/page"),
        )
        .await?;
        drop(client.take());

        assert_eq!(join_cookie_peer(&mut server).await?, ORDERED_COOKIE_CRUMBS);
        Ok(())
    })
    .await;

    let server_stop = stop_cookie_peer(server).await;
    drop(client);
    finish_with_cleanup(result, server_stop)
}

#[tokio::test]
async fn http3_learns_repeated_set_cookie_and_emits_one_field_per_cookie_in_order() -> TestResult<()>
{
    let mut server = None;
    let mut client = None;

    let result = bounded(async {
        let identity = TestIdentity::generate()?;
        let (address, endpoint) = server_endpoint(&identity)?;
        let (first_done, wait_for_first) = oneshot::channel();
        let (second_done, wait_for_second) = oneshot::channel();
        server = Some(ConnectionPeer::from_task(tokio::spawn(async move {
            let (first, mut stream, mut connection) = accept_request(&endpoint).await?;
            assert_cookie_fields(first.headers(), &[])?;
            stream
                .send_response(response_with_cookies(&LEARNED_COOKIES)?)
                .await?;
            stream.finish().await?;
            wait_for_first.await.map_err(io::Error::other)?;
            drop(stream);

            let resolver = connection
                .accept()
                .await?
                .ok_or("HTTP/3 connection closed before cookie follow-up")?;
            let (second, mut stream) = resolver.resolve_request().await?;
            let observed = cookie_fields(second.headers())?;
            stream
                .send_response(Response::builder().status(204).body(())?)
                .await?;
            stream.finish().await?;
            wait_for_second.await.map_err(io::Error::other)?;
            drop((stream, connection));
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(observed)
        })));

        client = Some(cookie_client_builder(&identity).cookies().build()?);
        let session = client.as_ref().ok_or("cookie client owner missing")?;
        send_and_drain(
            session,
            HttpProtocol::Http3,
            &format!("https://{address}/seed"),
        )
        .await?;
        first_done
            .send(())
            .map_err(|_| "HTTP/3 server stopped after its first response")?;
        send_and_drain(
            session,
            HttpProtocol::Http3,
            &format!("https://{address}/next/page"),
        )
        .await?;
        second_done
            .send(())
            .map_err(|_| "HTTP/3 server stopped after its second response")?;

        assert_eq!(join_cookie_peer(&mut server).await?, ORDERED_COOKIE_CRUMBS);
        Ok(())
    })
    .await;

    let server_stop = stop_cookie_peer(server).await;
    drop(client);
    finish_with_cleanup(result, server_stop)
}

#[tokio::test]
async fn caller_cookie_suppresses_injection_but_response_learning_continues() -> TestResult<()> {
    let mut server = None;
    let mut client = None;

    let result = bounded(async {
        let identity = TestIdentity::generate()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let acceptor = identity.acceptor(H2_ALPN)?;
        server = Some(ConnectionPeer::from_task(tokio::spawn(async move {
            let stream = accept_tls(&listener, &acceptor).await?;
            let mut connection = ::http2::server::handshake(stream).await?;

            let mut first = accept_http2(&mut connection).await?;
            assert_cookie_fields(first.0.headers(), &[])?;
            first
                .1
                .send_response(response_with_cookies(&["stored=one; Path=/"])?, true)?;

            let mut second = accept_http2(&mut connection).await?;
            let explicit = cookie_fields(second.0.headers())?;
            second
                .1
                .send_response(response_with_cookies(&["learned=two; Path=/"])?, true)?;

            let mut third = accept_http2(&mut connection).await?;
            let learned = cookie_fields(third.0.headers())?;
            third
                .1
                .send_response(Response::builder().status(204).body(())?, true)?;
            drop((first, second, third));
            std::future::poll_fn(|context| connection.poll_closed(context)).await?;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>((explicit, learned))
        })));

        client = Some(cookie_client_builder(&identity).cookies().build()?);
        let session = client.as_ref().ok_or("cookie client owner missing")?;
        let url = format!("https://{address}/");
        send_and_drain(session, HttpProtocol::Http2, &url).await?;
        session
            .get_with_protocol(HttpProtocol::Http2, &url)?
            .header(RequestHeader::new("cookie", "manual=caller"))
            .send()
            .await?
            .into_body()
            .collect()
            .await?;
        send_and_drain(session, HttpProtocol::Http2, &url).await?;
        drop(client.take());

        let (explicit, learned) = join_cookie_peer(&mut server).await?;
        assert_eq!(explicit, ["manual=caller"]);
        assert_eq!(learned, ["stored=one", "learned=two"]);
        Ok(())
    })
    .await;

    let server_stop = stop_cookie_peer(server).await;
    drop(client);
    finish_with_cleanup(result, server_stop)
}

#[tokio::test]
async fn dropping_body_after_headers_preserves_learned_cookie() -> TestResult<()> {
    let mut server = None;
    let mut client = None;

    let result = bounded(async {
        let identity = TestIdentity::generate()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let acceptor = identity.acceptor(H2_ALPN)?;
        server = Some(ConnectionPeer::from_task(tokio::spawn(async move {
            let stream = accept_tls(&listener, &acceptor).await?;
            let mut connection = ::http2::server::handshake(stream).await?;
            let (first_request, mut first_response) = accept_http2(&mut connection).await?;
            assert_cookie_fields(first_request.headers(), &[])?;
            let mut first_body = first_response.send_response(
                response_with_cookies(&["cancelled=kept; Path=/"])?,
                false,
            )?;
            first_body.send_data(Bytes::from_static(b"partial"), false)?;

            let mut reset = None;
            let mut later = None;
            while reset.is_none() || later.is_none() {
                let accepting = later.is_none();
                tokio::select! {
                    observed = std::future::poll_fn(|context| first_body.poll_reset(context)), if reset.is_none() => {
                        reset = Some(observed?);
                    }
                    // The reset can arrive in a later read than the request, so the
                    // connection is read until both are held.
                    incoming = std::future::poll_fn(|context| {
                        if accepting {
                            connection.poll_accept(context).map(Ok)
                        } else {
                            connection.poll_closed(context).map(Err)
                        }
                    }) => match incoming {
                        Ok(request) => later = Some(request.ok_or("connection closed before later request")??),
                        Err(closed) => {
                            closed?;
                            return Err("connection closed before the stream reset".into());
                        }
                    },
                }
            }

            let (later_request, mut later_response) = later.ok_or("later request was not retained")?;
            let observed = cookie_fields(later_request.headers())?;
            later_response
                .send_response(Response::builder().status(204).body(())?, true)?;
            drop((first_request, first_body, first_response, later_request, later_response));
            std::future::poll_fn(|context| connection.poll_closed(context)).await?;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>((
                reset.ok_or("stream reset was not retained")?,
                observed,
            ))
        })));

        client = Some(cookie_client_builder(&identity).cookies().build()?);
        let session = client.as_ref().ok_or("cookie client owner missing")?;
        let response = session
            .get_with_protocol(HttpProtocol::Http2, &format!("https://{address}/abandoned"))?
            .send()
            .await?;
        drop(response);
        send_and_drain(
            session,
            HttpProtocol::Http2,
            &format!("https://{address}/later"),
        )
        .await?;
        drop(client.take());

        let (reset, observed) = join_cookie_peer(&mut server).await?;
        assert_eq!(reset, ::http2::Reason::CANCEL);
        assert_eq!(observed, ["cancelled=kept"]);
        Ok(())
    })
    .await;

    let server_stop = stop_cookie_peer(server).await;
    drop(client);
    finish_with_cleanup(result, server_stop)
}

#[tokio::test]
async fn rejected_response_cookies_do_not_block_independent_siblings() -> TestResult<()> {
    let mut server = None;
    let mut client = None;
    let mut proxy = None;

    let result = bounded(async {
        let identity = NamedTestIdentity::generate()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let acceptor = identity.acceptor(H1_ALPN)?;
        server = Some(ConnectionPeer::from_task(tokio::spawn(async move {
            let mut first = accept_tls(&listener, &acceptor).await?;
            let first_request = read_head(&mut first).await?;
            write_http1_response(
                &mut first,
                &[
                    "before=one; Path=/",
                    "=missing-name",
                    "partitioned=ignored; Partitioned",
                    "suffix=ignored; Domain=com",
                    "after=two; Path=/",
                ],
            )
            .await?;

            let mut second = accept_tls(&listener, &acceptor).await?;
            let second_request = read_head(&mut second).await?;
            write_http1_response(&mut second, &[]).await?;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>((first_request, second_request))
        })));

        let proxy_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let proxy_address = proxy_listener.local_addr()?;
        proxy = Some(ConnectionPeer::from_task(spawn_cookie_proxy(
            proxy_listener,
            address,
            2,
            None,
        )));
        let route = Route::http_proxy(HttpProxy::new(&format!("http://{proxy_address}"))?);
        let mut tls = tls_settings();
        tls.alpn_protocols = vec![Box::from(&b"http/1.1"[..])];
        client = Some(
            Client::builder(ClientProfile::new(tls))
                .add_root_certificate_der(identity.root_der)
                .route(route)
                .cookies()
                .build()?,
        );
        let session = client.as_ref().ok_or("cookie client owner missing")?;
        let url = format!("https://example.com:{}/", address.port());
        send_and_drain(session, HttpProtocol::Http1, &url).await?;
        send_and_drain(session, HttpProtocol::Http1, &url).await?;

        let (first, second) = join_cookie_peer(&mut server).await?;
        assert_eq!(join_cookie_peer(&mut proxy).await?.len(), 2);
        assert_http1_cookie_fields(&first, &[])?;
        assert_http1_cookie_fields(&second, &["Cookie: before=one; after=two"])?;
        assert_eq!(
            session.cookie_jar().ok_or("cookie jar was disabled")?.len(),
            2
        );
        Ok(())
    })
    .await;

    let server_stop = stop_cookie_peer(server).await;
    let proxy_stop = stop_cookie_peer(proxy).await;
    let cleanup = finish_with_cleanup(server_stop, proxy_stop);
    drop(client);
    finish_with_cleanup(result, cleanup)
}

#[tokio::test]
async fn profile_cookie_placement_positions_the_jar_field() -> TestResult<()> {
    let mut server = None;
    let mut client = None;

    let result = bounded(async {
        let identity = TestIdentity::generate()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let acceptor = identity.acceptor(H1_ALPN)?;
        server = Some(ConnectionPeer::from_task(tokio::spawn(async move {
            let mut requests = Vec::new();
            for _ in 0..2 {
                let mut stream = accept_tls(&listener, &acceptor).await?;
                requests.push(read_head(&mut stream).await?);
                write_http1_response(&mut stream, &[]).await?;
            }
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(requests)
        })));

        let url = format!("https://{address}/");
        let caller_fields = || {
            vec![
                RequestHeader::new("User-Agent", "test"),
                RequestHeader::new("Referer", "https://example.test/"),
                RequestHeader::new("Sec-Fetch-Dest", "empty"),
                RequestHeader::new("Priority", "u=4"),
            ]
        };
        for placement in [firefox::v157_cookie_placement(), CookiePlacement::last()] {
            let profile = ClientProfile::new(tls_settings()).with_cookie_placement(placement);
            client = Some(
                Client::builder(profile)
                    .add_root_certificate_der(identity.root_der.clone())
                    .cookies()
                    .build()?,
            );
            let session = client.as_ref().ok_or("cookie client owner missing")?;
            session
                .cookie_jar()
                .ok_or("cookie jar was disabled")?
                .set_cookie(&url, "sid=1")?;
            let response = session
                .get_with_protocol(HttpProtocol::Http1, &url)?
                .headers(caller_fields())
                .send()
                .await?;
            response.into_body().collect().await?;
            drop(client.take());
        }

        let requests = join_cookie_peer(&mut server).await?;
        assert_eq!(
            field_names(&requests[0])?,
            [
                "Host",
                "User-Agent",
                "Referer",
                "Cookie",
                "Sec-Fetch-Dest",
                "Priority"
            ]
        );
        assert_eq!(
            field_names(&requests[1])?,
            [
                "Host",
                "User-Agent",
                "Referer",
                "Sec-Fetch-Dest",
                "Priority",
                "Cookie"
            ]
        );
        Ok(())
    })
    .await;

    let server_stop = stop_cookie_peer(server).await;
    drop(client);
    finish_with_cleanup(result, server_stop)
}

fn field_names(head: &[u8]) -> TestResult<Vec<String>> {
    Ok(std::str::from_utf8(head)?
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':').map(|(name, _)| name.to_owned()))
        .collect())
}

fn spawn_cookie_redirect_peer(
    first_listener: TcpListener,
    first_acceptor: SslAcceptor,
    second_listener: TcpListener,
    second_acceptor: SslAcceptor,
    second_address: SocketAddr,
    wait_for_client: oneshot::Receiver<()>,
    mut control: Option<redirect_drivers::RedirectPeerControl>,
) -> JoinHandle<TestResult<()>> {
    tokio::spawn(async move {
        let mut first_driver = None;
        let mut second_driver = None;
        let operation = async {
            let first = accept_tls(&first_listener, &first_acceptor).await?;
            let mut first_connection = ::http2::server::handshake(first).await?;
            let (initial, mut initial_response) = accept_http2(&mut first_connection).await?;
            assert_eq!(initial.uri().path(), "/start");
            assert_eq!(cookie_fields(initial.headers())?, ["manual=first"]);
            assert_eq!(
                initial.headers().get("authorization"),
                Some(&"secret".parse()?)
            );
            assert_eq!(
                initial.headers().get("proxy-authorization"),
                Some(&"proxy".parse()?)
            );
            assert_eq!(initial.headers().get("cookie2"), Some(&"legacy".parse()?));
            initial_response.send_response(
                Response::builder()
                    .status(StatusCode::TEMPORARY_REDIRECT)
                    .header("location", format!("https://{second_address}/final"))
                    .header(SET_COOKIE, "learned=redirect; Secure; Path=/")
                    .header("content-length", "0")
                    .body(())?,
                true,
            )?;
            drop(initial);
            drop(initial_response);
            first_driver = Some(spawn_cookie_redirect_driver(
                first_connection,
                control.as_mut().and_then(|control| control.first.take()),
            ));

            let second = accept_tls(&second_listener, &second_acceptor).await?;
            let mut second_connection = ::http2::server::handshake(second).await?;
            let (followed, mut final_response) = accept_http2(&mut second_connection).await?;
            assert_eq!(followed.uri().path(), "/final");
            assert_eq!(cookie_fields(followed.headers())?, ["learned=redirect"]);
            assert!(!followed.headers().contains_key("authorization"));
            assert!(!followed.headers().contains_key("proxy-authorization"));
            assert!(!followed.headers().contains_key("cookie2"));
            final_response.send_response(Response::builder().status(204).body(())?, true)?;
            drop(followed);
            drop(final_response);
            second_driver = Some(spawn_cookie_redirect_driver(
                second_connection,
                control.as_mut().and_then(|control| control.second.take()),
            ));

            wait_for_client
                .await
                .map_err(|_| -> Box<dyn Error + Send + Sync> {
                    "client stopped before redirected response completion".into()
                })
        }
        .await;

        match control {
            None => redirect_driver_outcome(operation, first_driver, second_driver).await,
            Some(control) => {
                let operation = match operation {
                    Ok(()) => control.operation,
                    Err(error) => Err(error),
                };

                match control.cleanup {
                    redirect_drivers::DriverCleanup::ActualAbort => {
                        redirect_driver_outcome(operation, first_driver, second_driver).await
                    }
                    redirect_drivers::DriverCleanup::Observe(sender) => {
                        let first = stop_cookie_peer(first_driver).await;
                        let second = stop_cookie_peer(second_driver).await;
                        let observed = sender.send([first, second]).map_err(
                            |_| -> Box<dyn Error + Send + Sync> {
                                "driver result observer disappeared".into()
                            },
                        );
                        finish_with_cleanup(operation, observed)
                    }
                }
            }
        }
    })
}

fn spawn_cookie_redirect_driver(
    mut connection: ::http2::server::Connection<SslStream<TcpStream>, Bytes>,
    gate: Option<redirect_drivers::DriverGate>,
) -> ConnectionPeer<TestResult<()>> {
    let (started, gate) = match gate {
        Some(gate) => (
            Some(gate.started),
            Some((gate.role, gate.trigger, gate.completed)),
        ),
        None => (None, None),
    };

    let task = tokio::spawn(async move {
        match gate {
            None => {
                std::future::poll_fn(|context| connection.poll_closed(context)).await?;
                Ok(())
            }
            Some((role, trigger, completed)) => {
                tokio::select! {
                    result = std::future::poll_fn(|context| connection.poll_closed(context)) => {
                        result?;
                        Err("redirect driver closed before its controlled completion".into())
                    }
                    result = trigger => {
                        result.map_err(io::Error::other)?;
                        completed.send(role).map_err(|_| "driver completion observer disappeared")?;
                        Err(io::Error::new(io::ErrorKind::PermissionDenied, redirect_drivers::DriverFailure(role)).into())
                    }
                }
            }
        }
    });
    if let Some(Err(backup)) = started.map(|started| started.send(task.abort_handle())) {
        backup.abort();
    }

    ConnectionPeer::from_task(task)
}

async fn redirect_driver_outcome(
    operation: TestResult<()>,
    first_driver: Option<ConnectionPeer<TestResult<()>>>,
    second_driver: Option<ConnectionPeer<TestResult<()>>>,
) -> TestResult<()> {
    let first = stop_cookie_peer(first_driver).await;
    let second = stop_cookie_peer(second_driver).await;
    finish_with_cleanup(operation, finish_with_cleanup(first, second))
}

fn spawn_canonical_cookie_peer(
    listener: TcpListener,
    acceptor: SslAcceptor,
    control: Option<task_ownership::CookiePeerControl>,
) -> JoinHandle<TestResult<Vec<Vec<u8>>>> {
    tokio::spawn(async move {
        let (mut first_ready, lifetime) = match control {
            Some(control) => (Some(control.first_ready), Some(control.lifetime)),
            None => (None, None),
        };

        let mut requests = Vec::new();
        for cookies in [&LEARNED_COOKIES[..], &[][..]] {
            let mut stream = accept_tls(&listener, &acceptor).await?;
            requests.push(read_head(&mut stream).await?);
            write_http1_response(&mut stream, cookies).await?;

            if let Some(ready) = first_ready.take() {
                ready
                    .send(requests[0].clone())
                    .map_err(|_| "cookie readiness observer disappeared")?;
            }
        }

        drop(lifetime);
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(requests)
    })
}

fn spawn_cookie_proxy(
    listener: TcpListener,
    origin: SocketAddr,
    count: usize,
    control: Option<task_ownership::ProxyPeerControl>,
) -> JoinHandle<TestResult<Vec<Vec<u8>>>> {
    tokio::spawn(async move {
        let (first_ready, lifetime) = match control {
            Some(control) => (Some(control.first_ready), Some(control.lifetime)),
            None => (None, None),
        };

        let result = forward_connects(listener, origin, count, first_ready).await;
        drop(lifetime);

        result
    })
}

async fn cookie_peer_outcome(
    operation: TestResult<()>,
    mut peer: ConnectionPeer<TestResult<Vec<Vec<u8>>>>,
) -> TestResult<Vec<Vec<u8>>> {
    if let Err(error) = operation {
        return finish_with_cleanup(Err(error), peer.stop().await);
    }

    match timeout(TEST_TIMEOUT, &mut peer).await {
        Ok(result) => result?,
        Err(source) => {
            finish_with_cleanup(Err(CookieDeadline { source }.into()), peer.stop().await)
        }
    }
}

async fn join_cookie_peer<T>(peer: &mut Option<ConnectionPeer<TestResult<T>>>) -> TestResult<T> {
    let result = peer.as_mut().ok_or("cookie fixture owner missing")?.await;
    drop(peer.take());
    result?
}

async fn stop_cookie_peer<T: Send + 'static>(
    peer: Option<ConnectionPeer<TestResult<T>>>,
) -> TestResult<()> {
    match peer {
        Some(peer) => peer.stop().await,
        None => Ok(()),
    }
}

fn cookie_client_builder(identity: &TestIdentity) -> ClientBuilder {
    let profile = ClientProfile::new(tls_settings())
        .with_http2(chrome::v154_http2())
        .with_http3(client_settings());
    Client::builder(profile).add_root_certificate_der(identity.root_der.clone())
}

async fn send_and_drain(
    session: &phantom::Client,
    protocol: HttpProtocol,
    url: &str,
) -> TestResult<()> {
    let response = session.get_with_protocol(protocol, url)?.send().await?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.into_body().collect().await?;
    Ok(())
}

async fn accept_tls(
    listener: &TcpListener,
    acceptor: &SslAcceptor,
) -> TestResult<SslStream<TcpStream>> {
    let (tcp, _) = listener.accept().await?;
    let ssl = Ssl::new(acceptor.context())?;
    let mut stream = SslStream::new(ssl, tcp)?;
    Pin::new(&mut stream).accept().await?;
    Ok(stream)
}

async fn write_http1_response(
    stream: &mut SslStream<TcpStream>,
    cookies: &[&str],
) -> TestResult<()> {
    stream
        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n")
        .await?;
    for cookie in cookies {
        stream.write_all(b"Set-Cookie: ").await?;
        stream.write_all(cookie.as_bytes()).await?;
        stream.write_all(b"\r\n").await?;
    }
    stream.write_all(b"\r\n").await?;
    stream.shutdown().await?;
    Ok(())
}

fn response_with_cookies(cookies: &[&str]) -> Result<Response<()>, http::Error> {
    let mut response = Response::builder().status(StatusCode::NO_CONTENT);
    for cookie in cookies {
        response = response.header(SET_COOKIE, *cookie);
    }
    response.body(())
}

async fn accept_http2<T>(
    connection: &mut ::http2::server::Connection<T, Bytes>,
) -> TestResult<(
    Request<::http2::RecvStream>,
    ::http2::server::SendResponse<Bytes>,
)>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    Ok(connection
        .accept()
        .await
        .ok_or("connection closed before expected request")??)
}

fn cookie_fields(headers: &HeaderMap) -> TestResult<Vec<String>> {
    let values = headers
        .get_all(COOKIE)
        .iter()
        .map(|value| value.to_str().map(str::to_owned))
        .collect::<Result<Vec<_>, _>>()?;
    if !values.is_empty() {
        let name = headers
            .keys()
            .find(|name| name.as_str().eq_ignore_ascii_case("cookie"))
            .ok_or("Cookie value had no field name")?;
        assert_eq!(name.as_str(), "cookie");
    }
    Ok(values)
}

struct NamedTestIdentity {
    root_der: Vec<u8>,
    leaf_der: Vec<u8>,
    private_key_der: Vec<u8>,
}

impl NamedTestIdentity {
    fn generate() -> TestResult<Self> {
        let mut root_params = CertificateParams::new(Vec::<String>::new())?;
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];
        let root = CertifiedIssuer::self_signed(
            root_params,
            KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?,
        )?;

        let mut leaf_params = CertificateParams::new(vec!["example.com".to_owned()])?;
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf_params.use_authority_key_identifier_extension = true;
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let leaf = leaf_params.signed_by(&leaf_key, &root)?;
        Ok(Self {
            root_der: root.der().to_vec(),
            leaf_der: leaf.der().to_vec(),
            private_key_der: leaf_key.serialize_der(),
        })
    }

    fn acceptor(&self, alpn: &'static [u8]) -> TestResult<SslAcceptor> {
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
        let certificate = X509::from_der(&self.leaf_der)?;
        let private_key = PKey::private_key_from_pkcs8(&self.private_key_der)?;
        acceptor.set_certificate(&certificate)?;
        acceptor.set_private_key(&private_key)?;
        acceptor.add_extra_chain_cert(X509::from_der(&self.root_der)?)?;
        acceptor.check_private_key()?;
        acceptor.set_alpn_select_callback(move |_, offered| {
            select_next_proto(alpn, offered).ok_or(AlpnError::NOACK)
        });
        Ok(acceptor.build())
    }
}

async fn forward_connects(
    listener: TcpListener,
    origin: SocketAddr,
    count: usize,
    mut first_ready: Option<oneshot::Sender<Vec<u8>>>,
) -> TestResult<Vec<Vec<u8>>> {
    let mut requests = Vec::with_capacity(count);
    for _ in 0..count {
        let (mut client, _) = listener.accept().await?;
        requests.push(read_head(&mut client).await?);
        if let Some(ready) = first_ready.take() {
            ready
                .send(requests[0].clone())
                .map_err(|_| "CONNECT readiness observer disappeared")?;
        }

        let mut upstream = TcpStream::connect(origin).await?;
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        client.flush().await?;
        copy_bidirectional(&mut client, &mut upstream).await?;
    }
    Ok(requests)
}

fn assert_cookie_fields(headers: &HeaderMap, expected: &[&str]) -> TestResult<()> {
    assert_eq!(cookie_fields(headers)?, expected);
    Ok(())
}

fn assert_http1_cookie_fields(head: &[u8], expected: &[&str]) -> TestResult<()> {
    let head = std::str::from_utf8(head)?;
    let actual = head
        .split("\r\n")
        .filter(|line| {
            line.split_once(':')
                .is_some_and(|(name, _)| name.eq_ignore_ascii_case("cookie"))
        })
        .collect::<Vec<_>>();
    assert_eq!(actual, expected);
    Ok(())
}

async fn bounded<F>(future: F) -> TestResult<()>
where
    F: Future<Output = TestResult<()>>,
{
    timeout(TEST_TIMEOUT, future)
        .await
        .map_err(|source| CookieDeadline { source })?
}
