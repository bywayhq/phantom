//! Redirect behavior exercised through the public session paths.

use std::{
    error::Error,
    future::{Future, poll_fn},
    net::Ipv4Addr,
    num::NonZeroUsize,
    pin::Pin,
    task::Poll,
    time::Duration,
};

use btls::ssl::{Ssl, SslAcceptor};
use bytes::{Buf, Bytes};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use phantom::{
    Client, ClientBuilder, HttpProtocol, PreparedRequestTemplate, RedirectPolicy, RequestErrorKind,
    RequestHeader, ResponseInfo,
    profile::{ClientProfile, CookiePlacement, RequestField, RequestTemplate},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};
use tokio_btls::SslStream;

use crate::support::deadline::FixtureDeadline;
use crate::support::h3 as h3_support;
use crate::support::tls as tls_support;
use crate::support::tunnel_proxy::{ConnectionPeer, finish_with_cleanup};
use hop_server::HopServer;
use tls_support::{H2_ALPN, TestIdentity, client_builder};

mod async_policy;
mod custom_policy;
mod history;
mod hop_server;
mod request_policy;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);
type TestResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

#[tokio::test]
async fn session_matches_redirect_and_url_contract() -> TestResult<()> {
    let mut server = None;
    let primary = bounded(async {
        let identity = TestIdentity::generate()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let acceptor = identity.acceptor(H2_ALPN)?;
        let (first_drained, wait_for_first_drain) = oneshot::channel();
        server = Some(ConnectionPeer::spawn(async move {
            let first = accept_tls(&listener, &acceptor).await?;
            serve_redirect_probe(first, StatusCode::FOUND, b"probe-302").await?;
            first_drained
                .send(())
                .map_err(|_| "client stopped before the first connection drained")?;

            let replacement = accept_tls(&listener, &acceptor).await?;
            serve_redirect_probe(replacement, StatusCode::TEMPORARY_REDIRECT, b"probe-307").await
        }));

        let one = NonZeroUsize::MIN;
        let session = client_builder(&identity, true)
            .redirect_policy(RedirectPolicy::limited(one))
            .build()?;

        let found = send_redirect_probe(&session, address, 302, b"probe-302").await?;
        assert_eq!(found.status(), StatusCode::OK);
        assert_response_info(
            &found,
            &format!("https://{address}/.well-known/phantom/redirect/302/final"),
        )?;
        found.into_body().collect().await?;

        if wait_for_first_drain.await.is_err() {
            // The server dropped the signal because its task failed; report
            // that failure rather than the lost signal.
            server
                .as_mut()
                .ok_or("redirect peer was not started")?
                .join()
                .await??;
            return Err("server stopped before the first connection drained".into());
        }

        let temporary = send_redirect_probe(&session, address, 307, b"probe-307").await?;
        assert_eq!(temporary.status(), StatusCode::OK);
        assert_response_info(
            &temporary,
            &format!("https://{address}/.well-known/phantom/redirect/307/final"),
        )?;
        temporary.into_body().collect().await?;

        drop(session);
        server
            .as_mut()
            .ok_or("redirect peer was not started")?
            .join()
            .await??;
        Ok(())
    })
    .await;
    let server_cleanup = match server.as_mut() {
        Some(peer) => peer.shutdown().await,
        None => Ok(()),
    };
    finish_with_cleanup(primary, server_cleanup)
}

#[tokio::test]
async fn http1_redirect_does_not_drain_an_adversarial_body() -> TestResult<()> {
    let mut server = None;
    let primary = bounded(async {
        let identity = TestIdentity::generate()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let acceptor = identity.acceptor(tls_support::H1_ALPN)?;
        server = Some(ConnectionPeer::spawn(async move {
            let mut first = accept_tls(&listener, &acceptor).await?;
            let first_head = tls_support::read_head(&mut first).await?;
            assert!(first_head.starts_with(b"POST /start HTTP/1.1\r\n"));
            let mut first_body = [0_u8; 7];
            first.read_exact(&mut first_body).await?;
            assert_eq!(&first_body, b"payload");
            first
                .write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: /a/%2e%2e/final\r\nContent-Length: 1024\r\n\r\nx",
                )
                .await?;
            first.flush().await?;

            let mut replacement = accept_tls(&listener, &acceptor).await?;
            let final_head = tls_support::read_head(&mut replacement).await?;
            assert!(final_head.starts_with(b"GET /final HTTP/1.1\r\n"));
            assert!(!contains_header(&final_head, b"content-length"));
            replacement
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await?;
            replacement.shutdown().await?;
            Ok::<_, Box<dyn Error + Send + Sync>>(())
        }));

        let session = client_builder(&identity, false)
            .redirect_policy(RedirectPolicy::limited(NonZeroUsize::MIN))
            .build()?;
        let response = session
            .request(Method::POST, &format!("https://{address}/start"))?.protocol(HttpProtocol::Http1)
            .body(Bytes::from_static(b"payload"))
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_response_info(&response, &format!("https://{address}/final"))?;
        response.into_body().collect().await?;
        drop(session);
        server.as_mut().ok_or("redirect peer was not started")?.join().await??;
        Ok(())
    })
    .await;
    let server_cleanup = match server.as_mut() {
        Some(peer) => peer.shutdown().await,
        None => Ok(()),
    };
    finish_with_cleanup(primary, server_cleanup)
}

#[tokio::test]
async fn body_preserving_redirect_rejects_one_shot_stream_before_second_request() -> TestResult<()>
{
    let mut server = None;
    let primary = bounded(async {
        let identity = TestIdentity::generate()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let acceptor = identity.acceptor(tls_support::H1_ALPN)?;
        server = Some(ConnectionPeer::spawn(async move {
            let mut first = accept_tls(&listener, &acceptor).await?;
            let head = tls_support::read_head(&mut first).await?;
            let mut body = [0_u8; 7];
            first.read_exact(&mut body).await?;
            first
                .write_all(
                    b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n",
                )
                .await?;
            first.flush().await?;
            let second = timeout(Duration::from_millis(100), listener.accept()).await;
            Ok::<_, Box<dyn Error + Send + Sync>>((head, body, second.is_err()))
        }));

        let client = client_builder(&identity, false)
            .redirect_policy(RedirectPolicy::limited(NonZeroUsize::MIN))
            .build()?;
        let error = match client
            .request(Method::POST, &format!("https://{address}/start"))?.protocol(HttpProtocol::Http1)
            .streaming_body(Full::new(Bytes::from_static(b"payload")))
            .send()
            .await
        {
            Ok(_) => return Err("one-shot body was replayed across a 307 redirect".into()),
            Err(error) => error,
        };
        assert_eq!(error.kind(), RequestErrorKind::RequestBody);

        let (head, body, no_second_request) = server.as_mut().ok_or("redirect peer was not started")?.join().await??;
        assert!(head.starts_with(b"POST /start HTTP/1.1\r\n"));
        assert_eq!(&body, b"payload");
        assert!(no_second_request);
        Ok(())
    })
    .await;
    let server_cleanup = match server.as_mut() {
        Some(peer) => peer.shutdown().await,
        None => Ok(()),
    };
    finish_with_cleanup(primary, server_cleanup)
}

#[tokio::test]
async fn body_preserving_redirect_resends_a_buffered_stream() -> TestResult<()> {
    let mut server = None;
    let primary = bounded(async {
        let identity = TestIdentity::generate()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let acceptor = identity.acceptor(tls_support::H1_ALPN)?;
        server = Some(ConnectionPeer::spawn(async move {
            let mut requests = Vec::new();
            for response in [
                &b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /final\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"[..],
                &b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"[..],
            ] {
                let mut stream = accept_tls(&listener, &acceptor).await?;
                let head = tls_support::read_head(&mut stream).await?;
                let mut body = [0_u8; 7];
                stream.read_exact(&mut body).await?;
                stream.write_all(response).await?;
                stream.flush().await?;
                requests.push((head, body));
            }
            Ok::<_, Box<dyn Error + Send + Sync>>(requests)
        }));

        let client = client_builder(&identity, false)
            .redirect_policy(RedirectPolicy::limited(NonZeroUsize::MIN))
            .build()?;
        let response = client
            .request(Method::POST, &format!("https://{address}/start"))?.protocol(HttpProtocol::Http1)
            .buffered_streaming_body(Full::new(Bytes::from_static(b"payload")), 7)
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        response.into_body().collect().await?;
        drop(client);

        let requests = server.as_mut().ok_or("redirect peer was not started")?.join().await??;
        assert_eq!(requests.len(), 2);
        for ((head, body), path) in requests.iter().zip(["/start", "/final"]) {
            assert!(head.starts_with(format!("POST {path} HTTP/1.1\r\n").as_bytes()));
            let head = String::from_utf8_lossy(head).to_ascii_lowercase();
            assert!(head.contains("\r\ncontent-length: 7\r\n"), "{head}");
            assert_eq!(body, b"payload");
        }
        Ok(())
    })
    .await;
    let server_cleanup = match server.as_mut() {
        Some(peer) => peer.shutdown().await,
        None => Ok(()),
    };
    finish_with_cleanup(primary, server_cleanup)
}

#[tokio::test]
async fn body_preserving_redirect_rejects_a_buffered_stream_past_its_limit() -> TestResult<()> {
    let mut server = None;
    let primary = bounded(async {
        let identity = TestIdentity::generate()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let acceptor = identity.acceptor(tls_support::H1_ALPN)?;
        server = Some(ConnectionPeer::spawn(async move {
            let mut first = accept_tls(&listener, &acceptor).await?;
            tls_support::read_head(&mut first).await?;
            let mut body = [0_u8; 7];
            first.read_exact(&mut body).await?;
            first
                .write_all(
                    b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n",
                )
                .await?;
            first.flush().await?;
            let second = timeout(Duration::from_millis(100), listener.accept()).await;
            Ok::<_, Box<dyn Error + Send + Sync>>((body, second.is_err()))
        }));

        let client = client_builder(&identity, false)
            .redirect_policy(RedirectPolicy::limited(NonZeroUsize::MIN))
            .build()?;
        let error = match client
            .request(Method::POST, &format!("https://{address}/start"))?.protocol(HttpProtocol::Http1)
            .buffered_streaming_body(Full::new(Bytes::from_static(b"payload")), 6)
            .send()
            .await
        {
            Ok(_) => return Err("a body past its replay limit was sent again".into()),
            Err(error) => error,
        };
        assert_eq!(error.kind(), RequestErrorKind::RequestBody);

        // The first attempt still sent the whole body.
        let (body, no_second_request) = server.as_mut().ok_or("redirect peer was not started")?.join().await??;
        assert_eq!(&body, b"payload");
        assert!(no_second_request);
        Ok(())
    })
    .await;
    let server_cleanup = match server.as_mut() {
        Some(peer) => peer.shutdown().await,
        None => Ok(()),
    };
    finish_with_cleanup(primary, server_cleanup)
}

#[tokio::test]
async fn http3_temporary_redirect_replays_the_owned_body() -> TestResult<()> {
    let mut server = None;
    let primary = bounded(async {
        let identity = TestIdentity::generate()?;
        let (address, endpoint) = h3_support::server_endpoint(&identity)?;
        let (client_done, wait_for_client) = oneshot::channel();
        server = Some(ConnectionPeer::spawn(async move {
            let incoming = endpoint.accept().await.ok_or("test endpoint closed")?;
            let quic = incoming.await?;
            let mut connection =
                h3::server::Connection::new(h3_quinn::Connection::new(quic)).await?;

            let (initial, mut initial_stream) = accept_h3_request(&mut connection).await?;
            assert_eq!(initial.method(), Method::POST);
            assert_eq!(initial.uri().path(), "/start");
            assert_eq!(collect_h3_body(&mut initial_stream).await?, "payload");
            initial_stream
                .send_response(
                    Response::builder()
                        .status(StatusCode::TEMPORARY_REDIRECT)
                        .header("location", "/a/%2e%2e/final")
                        .header("content-length", "0")
                        .body(())?,
                )
                .await?;
            initial_stream.finish().await?;

            let (followed, mut followed_stream) = accept_h3_request(&mut connection).await?;
            assert_eq!(followed.method(), Method::POST);
            assert_eq!(followed.uri().path(), "/final");
            assert_eq!(collect_h3_body(&mut followed_stream).await?, "payload");
            followed_stream
                .send_response(
                    Response::builder()
                        .status(StatusCode::NO_CONTENT)
                        .body(())?,
                )
                .await?;
            followed_stream.finish().await?;
            wait_for_client
                .await
                .map_err(|_| "client stopped before HTTP/3 response completion")?;
            Ok::<_, Box<dyn Error + Send + Sync>>(())
        }));

        let session = http3_client_builder(&identity)
            .redirect_policy(RedirectPolicy::limited(NonZeroUsize::MIN))
            .build()?;
        let response = session
            .request(Method::POST, &format!("https://{address}/start"))?
            .protocol(HttpProtocol::Http3)
            .redirect_history(NonZeroUsize::MIN)
            .body(Bytes::from_static(b"payload"))
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_response_info(&response, &format!("https://{address}/final"))?;
        let history = response
            .extensions()
            .get::<phantom::RedirectHistory>()
            .ok_or("HTTP/3 history absent")?;
        assert_eq!(history.entries().len(), 1);
        assert_eq!(history.omitted_hops(), 0);
        let hop = &history.entries()[0];
        assert_eq!(
            hop.from_uri().to_string(),
            format!("https://{address}/start")
        );
        assert_eq!(hop.to_uri().to_string(), format!("https://{address}/final"));
        assert_eq!(hop.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(hop.method(), Method::POST);
        assert_eq!(hop.next_method(), Method::POST);
        response.into_body().collect().await?;
        client_done
            .send(())
            .map_err(|_| "HTTP/3 server stopped before client completion")?;
        drop(session);
        server
            .as_mut()
            .ok_or("redirect peer was not started")?
            .join()
            .await??;
        Ok(())
    })
    .await;
    let server_cleanup = match server.as_mut() {
        Some(peer) => peer.shutdown().await,
        None => Ok(()),
    };
    finish_with_cleanup(primary, server_cleanup)
}

#[tokio::test]
async fn h3_redirect_follows_before_response_fin_on_same_connection() -> TestResult<()> {
    let mut server = None;
    let primary = bounded(async {
        let identity = TestIdentity::generate()?;
        let (address, endpoint) = h3_support::server_endpoint(&identity)?;
        let callback = "/.well-known/phantom/h3-redirect/0123456789abcdef0123456789abcdef";
        let (client_done, wait_for_client) = oneshot::channel();
        server = Some(ConnectionPeer::spawn(async move {
            let incoming = endpoint.accept().await.ok_or("test endpoint closed")?;
            let quic = incoming.await?;
            let mut connection =
                h3::server::Connection::new(h3_quinn::Connection::new(quic)).await?;

            let (initial, mut initial_stream) = accept_h3_request(&mut connection).await?;
            assert_eq!(initial.method(), Method::GET);
            assert_eq!(initial.uri().path(), "/.well-known/phantom/h3-redirect");
            assert!(collect_h3_body(&mut initial_stream).await?.is_empty());
            initial_stream
                .send_response(
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header("location", callback)
                        .body(())?,
                )
                .await?;

            let (followed, mut followed_stream) = accept_h3_request(&mut connection).await?;
            assert_eq!(followed.method(), Method::GET);
            assert_eq!(followed.uri().path(), callback);
            assert!(collect_h3_body(&mut followed_stream).await?.is_empty());
            followed_stream
                .send_response(
                    Response::builder()
                        .status(StatusCode::NO_CONTENT)
                        .body(())?,
                )
                .await?;
            followed_stream.finish().await?;
            match initial_stream.finish().await {
                Ok(()) => {}
                Err(h3::error::StreamError::RemoteTerminate { code, .. })
                    if code == h3::error::Code::H3_REQUEST_CANCELLED => {}
                Err(error) => return Err(error.into()),
            }
            wait_for_client
                .await
                .map_err(|_| "client stopped before HTTP/3 response completion")?;
            Ok::<_, Box<dyn Error + Send + Sync>>(())
        }));

        let session = http3_client_builder(&identity)
            .redirect_policy(RedirectPolicy::limited(NonZeroUsize::MIN))
            .build()?;
        let response = session
            .get(&format!(
                "https://{address}/.well-known/phantom/h3-redirect"
            ))?
            .protocol(HttpProtocol::Http3)
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_response_info(&response, &format!("https://{address}{callback}"))?;
        response.into_body().collect().await?;
        client_done
            .send(())
            .map_err(|_| "HTTP/3 server stopped before client completion")?;
        drop(session);
        server
            .as_mut()
            .ok_or("redirect peer was not started")?
            .join()
            .await??;
        Ok(())
    })
    .await;
    let server_cleanup = match server.as_mut() {
        Some(peer) => peer.shutdown().await,
        None => Ok(()),
    };
    finish_with_cleanup(primary, server_cleanup)
}

#[tokio::test]
async fn plaintext_request_that_is_not_redirected_is_sent_with_a_policy() -> TestResult<()> {
    let mut server = None;
    let primary = bounded(async {
        let identity = TestIdentity::generate()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        server = Some(ConnectionPeer::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let head = tls_support::read_head(&mut stream).await?;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nplain")
                .await?;
            Ok::<_, Box<dyn Error + Send + Sync>>(head)
        }));

        let session = client_builder(&identity, false)
            .redirect_policy(RedirectPolicy::limited(NonZeroUsize::MIN))
            .build()?;
        let response = session
            .get(&format!("http://{address}/plain"))?
            .protocol(HttpProtocol::Http1)
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let info = response
            .extensions()
            .get::<ResponseInfo>()
            .ok_or("response omitted redirect metadata")?;
        assert_eq!(info.redirects_followed(), 0);
        assert_eq!(response.into_body().collect().await?.to_bytes(), "plain");

        let head = server
            .as_mut()
            .ok_or("redirect peer was not started")?
            .join()
            .await??;
        assert!(head.starts_with(b"GET /plain HTTP/1.1\r\n"));
        Ok(())
    })
    .await;
    let server_cleanup = match server.as_mut() {
        Some(peer) => peer.shutdown().await,
        None => Ok(()),
    };
    finish_with_cleanup(primary, server_cleanup)
}

#[tokio::test]
async fn plaintext_moved_permanently_to_https_is_followed() -> TestResult<()> {
    let mut plain = None;
    let mut secure = None;
    let primary = bounded(async {
        let identity = TestIdentity::generate()?;
        let secure_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let secure_address = secure_listener.local_addr()?;
        let acceptor = identity.acceptor(tls_support::H1_ALPN)?;
        let plain_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let plain_address = plain_listener.local_addr()?;
        let location = format!("https://{secure_address}/secure");
        plain = Some(ConnectionPeer::spawn(async move {
            let (mut stream, _) = plain_listener.accept().await?;
            let head = tls_support::read_head(&mut stream).await?;
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 301 Moved Permanently\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await?;
            Ok::<_, Box<dyn Error + Send + Sync>>(head)
        }));
        secure = Some(ConnectionPeer::spawn(async move {
            let mut stream = accept_tls(&secure_listener, &acceptor).await?;
            let head = tls_support::read_head(&mut stream).await?;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecure")
                .await?;
            Ok::<_, Box<dyn Error + Send + Sync>>(head)
        }));

        let session = client_builder(&identity, false)
            .redirect_policy(RedirectPolicy::limited(NonZeroUsize::MIN))
            .build()?;
        let response = session
            .get(&format!("http://{plain_address}/start"))?.protocol(HttpProtocol::Http1)
            .header(phantom::RequestHeader::new("Authorization", "Bearer origin"))
            .header(phantom::RequestHeader::new("X-Kept", "yes"))
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_response_info(&response, &format!("https://{secure_address}/secure"))?;
        assert_eq!(response.into_body().collect().await?.to_bytes(), "secure");

        let plain_head = plain.as_mut().ok_or("redirect peer was not started")?.join().await??;
        assert!(plain_head.starts_with(b"GET /start HTTP/1.1\r\n"));
        assert!(contains_header(&plain_head, b"authorization"));
        let secure_head = secure.as_mut().ok_or("redirect peer was not started")?.join().await??;
        assert!(secure_head.starts_with(b"GET /secure HTTP/1.1\r\n"));
        // A scheme change is a new origin, so credentials are dropped.
        assert!(!contains_header(&secure_head, b"authorization"));
        assert!(contains_header(&secure_head, b"x-kept"));
        Ok(())
    })
    .await;
    let plain_cleanup = match plain.as_mut() {
        Some(peer) => peer.shutdown().await,
        None => Ok(()),
    };
    let secure_cleanup = match secure.as_mut() {
        Some(peer) => peer.shutdown().await,
        None => Ok(()),
    };
    finish_with_cleanup(primary, finish_with_cleanup(plain_cleanup, secure_cleanup))
}

/// Credentials a template sends itself stay on a same-origin hop and leave at
/// the first cross-origin hop, for that hop and every later one, even back
/// to the first origin, as the caller's own do: Fetch's HTTP-redirect fetch
/// removes `Authorization` there whoever set it.
#[tokio::test]
async fn cross_origin_redirect_drops_template_and_caller_credentials() -> TestResult<()> {
    let mut first = None;
    let mut second = None;
    let primary = bounded(async {
        let first_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let first_address = first_listener.local_addr()?;
        let second_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let second_address = second_listener.local_addr()?;
        let (heads_tx, mut heads) = tokio::sync::mpsc::unbounded_channel();
        let routes = move |path: &str| match path {
            "/first" => Some(format!("http://{first_address}/same")),
            "/same" => Some(format!("http://{second_address}/cross")),
            "/cross" => Some(format!("http://{first_address}/back")),
            _ => None,
        };
        first = Some(HopServer::spawn(first_listener, heads_tx.clone(), routes));
        second = Some(HopServer::spawn(second_listener, heads_tx, routes));
        let fields = |names: [&str; 5]| {
            vec![
                RequestField::literal(names[0], "Bearer template"),
                RequestField::literal(names[1], "Basic dGVtcGxhdGU6c2VjcmV0"),
                RequestField::literal(names[2], "yes"),
                RequestField::literal(names[3], "template-key"),
                RequestField::required_caller(names[4]),
            ]
        };
        let template = PreparedRequestTemplate::new(RequestTemplate {
            http1_fields: fields([
                "Authorization",
                "Proxy-Authorization",
                "X-Kept",
                "X-Template-Key",
                "X-Hook-Key",
            ]),
            http2_fields: fields([
                "authorization",
                "proxy-authorization",
                "x-kept",
                "x-template-key",
                "x-hook-key",
            ]),
            http3_fields: None,
            http2_priority: None,
            requested_client_hint_placement: false,
            restarts_for_connection_accept_ch: false,
        })?;

        let profile = ClientProfile::new(tls_support::tls_settings())
            .with_cookie_placement(CookiePlacement::before_fields(["X-Kept"]));
        let session = Client::builder(profile)
            .redirect_policy(
                RedirectPolicy::limited(NonZeroUsize::new(3).ok_or("zero")?).credential_headers([
                    http::header::HeaderName::from_static("x-template-key"),
                    http::header::HeaderName::from_static("x-caller-key"),
                    http::header::HeaderName::from_static("x-hook-key"),
                ]),
            )
            .build()?;
        let hook_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = std::sync::Arc::clone(&hook_calls);
        let response = session
            .get(&format!("http://{first_address}/first"))?
            .protocol(HttpProtocol::Http1)
            .template(&template)
            .header(RequestHeader::new("cOoKiE", "manual=kept").sensitive())
            .header(RequestHeader::new("X-Caller-Key", "caller-key").sensitive())
            .header(RequestHeader::new("X-Unregistered", "kept").sensitive())
            .header_hook(move |context| {
                observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                context.append(RequestHeader::new("x-hook-key", "hook-key").sensitive())
            })
            .redirect_history(NonZeroUsize::new(3).ok_or("three is nonzero")?)
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(hook_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        let history = response
            .extensions()
            .get::<phantom::RedirectHistory>()
            .ok_or("cross-origin history absent")?;
        assert_eq!(history.entries().len(), 3);
        assert_eq!(history.omitted_hops(), 0);
        assert_eq!(
            history.entries()[1].to_uri().to_string(),
            format!("http://{second_address}/cross")
        );
        assert_eq!(
            history.entries()[2].to_uri().to_string(),
            format!("http://{first_address}/back")
        );
        for (path, credentials) in [
            ("/first", true),
            ("/same", true),
            ("/cross", false),
            ("/back", false),
        ] {
            let head = heads.recv().await.ok_or("a hop was not served")?;
            assert!(head.starts_with(format!("GET {path} HTTP/1.1\r\n").as_bytes()));
            assert_eq!(
                contains_header(&head, b"authorization"),
                credentials,
                "{path}"
            );
            assert_eq!(
                contains_header(&head, b"proxy-authorization"),
                credentials,
                "{path}"
            );
            assert_eq!(contains_header(&head, b"cookie"), credentials, "{path}");
            for name in [b"x-template-key".as_slice(), b"x-caller-key", b"x-hook-key"] {
                assert_eq!(contains_header(&head, name), credentials, "{path}");
            }
            assert!(contains_header(&head, b"x-unregistered"), "{path}");
            if credentials {
                let text = std::str::from_utf8(&head)?;
                assert!(
                    text.contains("\r\nCookie: manual=kept\r\nX-Kept: yes\r\n"),
                    "{path}"
                );
            }
            assert!(contains_header(&head, b"x-kept"), "{path}");
        }
        Ok(())
    })
    .await;
    let first_cleanup = match first.as_mut() {
        Some(peer) => peer.shutdown().await,
        None => Ok(()),
    };
    let second_cleanup = match second.as_mut() {
        Some(peer) => peer.shutdown().await,
        None => Ok(()),
    };
    finish_with_cleanup(primary, finish_with_cleanup(first_cleanup, second_cleanup))
}

/// A template slot for the caller's `Authorization` does not fail the hop
/// after a cross-origin redirect, which removed the caller's field: the
/// slot leaves with it, even when the template requires the field.
#[tokio::test]
async fn required_credential_slot_leaves_at_a_cross_origin_hop() -> TestResult<()> {
    let mut first = None;
    let mut second = None;
    let primary = bounded(async {
        let identity = TestIdentity::generate()?;
        let first_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let first_address = first_listener.local_addr()?;
        let second_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let second_address = second_listener.local_addr()?;
        let (heads_tx, mut heads) = tokio::sync::mpsc::unbounded_channel();
        let routes =
            move |path: &str| (path == "/first").then(|| format!("http://{second_address}/second"));
        first = Some(HopServer::spawn(first_listener, heads_tx.clone(), routes));
        second = Some(HopServer::spawn(second_listener, heads_tx, routes));
        let template = PreparedRequestTemplate::new(RequestTemplate {
            http1_fields: vec![RequestField::required_caller("Authorization")],
            http2_fields: vec![RequestField::required_caller("authorization")],
            http3_fields: None,
            http2_priority: None,
            requested_client_hint_placement: false,
            restarts_for_connection_accept_ch: false,
        })?;

        let session = client_builder(&identity, false)
            .redirect_policy(RedirectPolicy::limited(NonZeroUsize::MIN))
            .build()?;
        let response = session
            .get(&format!("http://{first_address}/first"))?
            .protocol(HttpProtocol::Http1)
            .header(phantom::RequestHeader::new(
                "Authorization",
                "Bearer caller",
            ))
            .template(&template)
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::OK);

        let first_head = heads
            .recv()
            .await
            .ok_or("the first request was not served")?;
        assert!(contains_header(&first_head, b"authorization"));
        let second_head = heads.recv().await.ok_or("the redirect was not served")?;
        assert!(second_head.starts_with(b"GET /second HTTP/1.1\r\n"));
        assert!(!contains_header(&second_head, b"authorization"));
        Ok(())
    })
    .await;
    let first_cleanup = match first.as_mut() {
        Some(peer) => peer.shutdown().await,
        None => Ok(()),
    };
    let second_cleanup = match second.as_mut() {
        Some(peer) => peer.shutdown().await,
        None => Ok(()),
    };
    finish_with_cleanup(primary, finish_with_cleanup(first_cleanup, second_cleanup))
}

#[tokio::test]
async fn a_default_client_follows_across_origins_without_credentials() -> TestResult<()> {
    let mut first = None;
    let mut second = None;
    let primary = bounded(async {
        let first_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let first_address = first_listener.local_addr()?;
        let second_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = second_listener.local_addr()?.port();
        let (heads_tx, mut heads) = tokio::sync::mpsc::unbounded_channel();
        let routes = move |path: &str| {
            (path == "/first").then(|| format!("http://other.test:{port}/second"))
        };
        first = Some(HopServer::spawn(first_listener, heads_tx.clone(), routes));
        second = Some(HopServer::spawn(second_listener, heads_tx, routes));

        let client = Client::builder(ClientProfile::new(tls_support::tls_settings()))
            .resolve("other.test", [Ipv4Addr::LOCALHOST.into()]);
        #[cfg(feature = "cookies")]
        let client = {
            let jar = phantom::CookieJar::default();
            jar.set_cookie(&format!("http://{first_address}/"), "jar=first; Path=/")?;
            client.cookie_jar(jar)
        };
        let response = client
            .build()?
            .get(&format!("http://{first_address}/first"))?
            .protocol(HttpProtocol::Http1)
            .header(RequestHeader::new("Authorization", "Bearer caller"))
            .header(RequestHeader::new("Proxy-Authorization", "Basic caller"))
            .header(RequestHeader::new("Cookie", "manual=1"))
            .header(RequestHeader::new("X-Other", "kept"))
            .send()
            .await;
        // A direct http:// request may not carry Proxy-Authorization at all.
        assert!(response.is_err());

        let client = Client::builder(ClientProfile::new(tls_support::tls_settings()))
            .resolve("other.test", [Ipv4Addr::LOCALHOST.into()]);
        #[cfg(feature = "cookies")]
        let client = {
            let jar = phantom::CookieJar::default();
            jar.set_cookie(&format!("http://{first_address}/"), "jar=first; Path=/")?;
            client.cookie_jar(jar)
        };
        let response = client
            .build()?
            .get(&format!("http://{first_address}/first"))?
            .protocol(HttpProtocol::Http1)
            .header(RequestHeader::new("Authorization", "Bearer caller"))
            .header(RequestHeader::new("Cookie", "manual=1"))
            .header(RequestHeader::new("X-Other", "kept"))
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::OK);

        let sent = heads
            .recv()
            .await
            .ok_or("the first request was not served")?;
        assert!(contains_header(&sent, b"authorization"));
        assert!(contains_header(&sent, b"cookie"));
        let followed = heads.recv().await.ok_or("the redirect was not served")?;
        assert!(followed.starts_with(b"GET /second HTTP/1.1\r\n"));
        assert!(!contains_header(&followed, b"authorization"));
        assert!(!contains_header(&followed, b"cookie"));
        assert!(contains_header(&followed, b"x-other"));
        Ok(())
    })
    .await;
    let first_cleanup = match first.as_mut() {
        Some(peer) => peer.shutdown().await,
        None => Ok(()),
    };
    let second_cleanup = match second.as_mut() {
        Some(peer) => peer.shutdown().await,
        None => Ok(()),
    };
    finish_with_cleanup(primary, finish_with_cleanup(first_cleanup, second_cleanup))
}

#[tokio::test]
async fn a_default_client_stops_after_ten_redirects_and_none_follows_nothing() -> TestResult<()> {
    let mut server = None;
    let primary = bounded(async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let (heads_tx, mut heads) = tokio::sync::mpsc::unbounded_channel();
        let routes = move |path: &str| (path == "/loop").then(|| "/loop".to_owned());
        server = Some(HopServer::spawn(listener, heads_tx, routes));
        let url = format!("http://{address}/loop");
        let client = Client::builder(ClientProfile::new(tls_support::tls_settings())).build()?;

        let error = client
            .get(&url)?
            .protocol(HttpProtocol::Http1)
            .send()
            .await
            .err()
            .ok_or("an endless redirect succeeded")?;
        assert_eq!(error.kind(), RequestErrorKind::Redirect);
        let mut served = 0;
        while heads.try_recv().is_ok() {
            served += 1;
        }
        assert_eq!(served, 11);

        let response = client
            .get(&url)?
            .protocol(HttpProtocol::Http1)
            .redirect_policy(RedirectPolicy::none())
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::FOUND);
        Ok(())
    })
    .await;
    let cleanup = match server.as_mut() {
        Some(peer) => peer.shutdown().await,
        None => Ok(()),
    };
    finish_with_cleanup(primary, cleanup)
}

#[tokio::test]
async fn a_downgrade_to_plaintext_is_returned_unless_allowed() -> TestResult<()> {
    bounded(async {
        let identity = TestIdentity::generate()?;
        let secure = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let secure_address = secure.local_addr()?;
        let plain = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let plain_address = plain.local_addr()?;
        let acceptor = identity.acceptor(tls_support::H1_ALPN)?;
        let server = async {
            let mut stream = accept_tls(&secure, &acceptor).await?;
            tls_support::read_head(&mut stream).await?;
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{plain_address}/\r\n\
                 Content-Length: 0\r\n\r\n"
            );
            stream.write_all(response.as_bytes()).await?;
            stream.flush().await?;
            Ok::<_, Box<dyn Error + Send + Sync>>(stream)
        };
        let caller = async {
            let response = client_builder(&identity, false)
                .build()?
                .get(&format!("https://{secure_address}/"))?
                .protocol(HttpProtocol::Http1)
                .send()
                .await?;
            Ok::<_, Box<dyn Error + Send + Sync>>(response)
        };
        let (_stream, response) = tokio::try_join!(server, caller)?;
        assert_eq!(response.status(), StatusCode::FOUND);
        assert!(
            timeout(Duration::from_millis(50), plain.accept())
                .await
                .is_err()
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn redirect_to_plaintext_preserves_exact_http2_and_the_attempt_budget() -> TestResult<()> {
    let mut secure = None;
    let mut plain = None;
    let primary = bounded(async {
        let identity = TestIdentity::generate()?;
        let secure_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let secure_address = secure_listener.local_addr()?;
        let acceptor = identity.acceptor(H2_ALPN)?;
        let plain_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let plain_address = plain_listener.local_addr()?;
        let location = format!("http://{plain_address}/plain");
        let (client_done, mut wait_for_client) = oneshot::channel::<()>();
        secure = Some(ConnectionPeer::spawn(async move {
            let stream = accept_tls(&secure_listener, &acceptor).await?;
            let mut connection = ::http2::server::handshake(stream).await?;
            let (request, mut respond) = accept_request(&mut connection).await?;
            assert_eq!(request.uri().path(), "/start");
            respond.send_response(
                Response::builder()
                    .status(StatusCode::MOVED_PERMANENTLY)
                    .header("location", location)
                    .header("content-length", "0")
                    .body(())?,
                true,
            )?;
            // Keep the connection served until the client has its result.
            tokio::select! {
                result = &mut wait_for_client => result?,
                closed = poll_fn(|context| connection.poll_closed(context)) => {
                    finish_h2_redirect(closed)?;
                    wait_for_client.await?;
                }
            }
            Ok::<_, Box<dyn Error + Send + Sync>>(())
        }));
        plain = Some(ConnectionPeer::spawn(async move {
            let (stream, _) = plain_listener.accept().await?;
            let mut connection = ::http2::server::handshake(stream).await?;
            let (request, mut respond) = accept_request(&mut connection).await?;
            assert_eq!(request.uri().scheme_str(), Some("http"));
            assert_eq!(request.uri().path(), "/plain");
            respond.send_response(
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-length", "0")
                    .body(())?,
                true,
            )?;
            connection.graceful_shutdown();
            finish_h2_redirect(poll_fn(|context| connection.poll_closed(context)).await)
        }));

        let session = client_builder(&identity, true)
            .redirect_policy(RedirectPolicy::limited(NonZeroUsize::MIN).allow_https_downgrade())
            .build()?;
        let budget = phantom::HttpAttemptBudget::new(2);
        let response = session
            .get(&format!("https://{secure_address}/start"))?
            .protocol(HttpProtocol::Http2)
            .attempt_budget(budget.clone())
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.version(), http::Version::HTTP_2);
        assert_response_info(&response, &format!("http://{plain_address}/plain"))?;
        assert!(response.into_body().collect_with_limit(0).await?.is_empty());
        assert_eq!(budget.remaining(), 0);
        client_done
            .send(())
            .map_err(|_| "redirect peer stopped before the client result")?;
        drop(session);
        secure
            .as_mut()
            .ok_or("redirect peer was not started")?
            .join()
            .await??;
        plain
            .as_mut()
            .ok_or("plaintext peer was not started")?
            .join()
            .await??;
        Ok(())
    })
    .await;
    let secure_cleanup = match secure.as_mut() {
        Some(peer) => peer.shutdown().await,
        None => Ok(()),
    };
    let plain_cleanup = match plain.as_mut() {
        Some(peer) => peer.shutdown().await,
        None => Ok(()),
    };
    finish_with_cleanup(primary, finish_with_cleanup(secure_cleanup, plain_cleanup))
}

#[tokio::test]
async fn negotiated_redirect_to_plaintext_is_followed_over_http1() -> TestResult<()> {
    let mut secure = None;
    let mut plain = None;
    let primary = bounded(async {
        let identity = TestIdentity::generate()?;
        let secure_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let secure_address = secure_listener.local_addr()?;
        let acceptor = identity.acceptor(tls_support::H1_ALPN)?;
        let plain_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let plain_address = plain_listener.local_addr()?;
        let location = format!("http://{plain_address}/plain");
        secure = Some(ConnectionPeer::spawn(async move {
            let mut stream = accept_tls(&secure_listener, &acceptor).await?;
            let head = tls_support::read_head(&mut stream).await?;
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await?;
            stream.flush().await?;
            Ok::<_, Box<dyn Error + Send + Sync>>(head)
        }));
        plain = Some(ConnectionPeer::spawn(async move {
            let (mut stream, _) = plain_listener.accept().await?;
            let head = tls_support::read_head(&mut stream).await?;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nplain")
                .await?;
            Ok::<_, Box<dyn Error + Send + Sync>>(head)
        }));

        let session = client_builder(&identity, true)
            .redirect_policy(RedirectPolicy::limited(NonZeroUsize::MIN).allow_https_downgrade())
            .build()?;
        let response = session
            .get(&format!("https://{secure_address}/start"))?
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_response_info(&response, &format!("http://{plain_address}/plain"))?;
        let protocol = response
            .extensions()
            .get::<ResponseInfo>()
            .map(ResponseInfo::protocol);
        assert_eq!(protocol, Some(HttpProtocol::Http1));
        assert_eq!(response.into_body().collect().await?.to_bytes(), "plain");

        assert!(
            secure
                .as_mut()
                .ok_or("redirect peer was not started")?
                .join()
                .await??
                .starts_with(b"GET /start HTTP/1.1\r\n")
        );
        assert!(
            plain
                .as_mut()
                .ok_or("redirect peer was not started")?
                .join()
                .await??
                .starts_with(b"GET /plain HTTP/1.1\r\n")
        );
        Ok(())
    })
    .await;
    let secure_cleanup = match secure.as_mut() {
        Some(peer) => peer.shutdown().await,
        None => Ok(()),
    };
    let plain_cleanup = match plain.as_mut() {
        Some(peer) => peer.shutdown().await,
        None => Ok(()),
    };
    finish_with_cleanup(primary, finish_with_cleanup(secure_cleanup, plain_cleanup))
}

async fn send_redirect_probe(
    session: &phantom::Client,
    address: std::net::SocketAddr,
    status: u16,
    body: &'static [u8],
) -> Result<Response<phantom::ResponseBody>, phantom::RequestError> {
    session
        .request(
            Method::POST,
            &format!("https://{address}/.well-known/phantom/redirect/{status}/start"),
        )?
        .protocol(HttpProtocol::Http2)
        .body(Bytes::from_static(body))
        .send()
        .await
}

async fn serve_redirect_probe(
    stream: SslStream<TcpStream>,
    status: StatusCode,
    expected_body: &'static [u8],
) -> TestResult<()> {
    let status_number = status.as_u16();
    let start_path = format!("/.well-known/phantom/redirect/{status_number}/start");
    let final_path = format!("/.well-known/phantom/redirect/{status_number}/final");
    let location = format!("/.well-known/phantom/redirect/{status_number}/a/%2e%2e/final");
    let mut connection = ::http2::server::handshake(stream).await?;

    let (initial, mut initial_response) = accept_request(&mut connection).await?;
    assert_eq!(initial.method(), Method::POST);
    assert_eq!(initial.uri().path(), start_path);
    let initial_body = collect_body(&mut connection, initial.into_body()).await?;
    assert_eq!(initial_body, expected_body);
    initial_response.send_response(
        Response::builder()
            .status(status)
            .header("location", location)
            .header("cache-control", "no-store")
            .header("content-length", "0")
            .body(())?,
        true,
    )?;

    let (followed, mut final_response) = accept_request(&mut connection).await?;
    assert_eq!(followed.uri().path(), final_path);
    let expected_method = if status == StatusCode::FOUND {
        Method::GET
    } else {
        Method::POST
    };
    assert_eq!(followed.method(), expected_method);
    let followed_body = collect_body(&mut connection, followed.into_body()).await?;
    let expected_followed_body: &[u8] = if status == StatusCode::FOUND {
        &[]
    } else {
        expected_body
    };
    assert_eq!(followed_body, expected_followed_body);
    final_response.send_response(
        Response::builder()
            .status(StatusCode::OK)
            .header("content-length", "0")
            .body(())?,
        true,
    )?;

    connection.graceful_shutdown();
    // The final response and graceful GOAWAY are the fixture's completion
    // boundary. The client may close its side while retiring this generation;
    // the next accepted connection below proves that it replaced the drain.
    finish_h2_redirect(poll_fn(|context| connection.poll_closed(context)).await)?;
    Ok(())
}

async fn accept_request<T>(
    connection: &mut ::http2::server::Connection<T, Bytes>,
) -> TestResult<(
    Request<::http2::RecvStream>,
    ::http2::server::SendResponse<Bytes>,
)>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    Ok(connection
        .accept()
        .await
        .ok_or("connection closed before expected request")??)
}

async fn collect_body<T>(
    connection: &mut ::http2::server::Connection<T, Bytes>,
    mut body: ::http2::RecvStream,
) -> TestResult<Bytes>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let mut received = Vec::new();
    loop {
        let chunk = poll_fn(|context| {
            if let Poll::Ready(item) = body.poll_data(context) {
                return Poll::Ready(item.transpose());
            }
            match connection.poll_closed(context) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(None)),
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await?;
        let Some(chunk) = chunk else {
            return Ok(Bytes::from(received));
        };
        received.extend_from_slice(&chunk);
        body.flow_control().release_capacity(chunk.len())?;
    }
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

type H3Connection = h3::server::Connection<h3_quinn::Connection, Bytes>;
type H3Stream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

async fn accept_h3_request(connection: &mut H3Connection) -> TestResult<(Request<()>, H3Stream)> {
    let resolver = connection
        .accept()
        .await?
        .ok_or("client closed before expected HTTP/3 request")?;
    Ok(resolver.resolve_request().await?)
}

async fn collect_h3_body(stream: &mut H3Stream) -> TestResult<Bytes> {
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await? {
        let remaining = chunk.remaining();
        body.extend_from_slice(&chunk.copy_to_bytes(remaining));
    }
    Ok(Bytes::from(body))
}

fn http3_client_builder(identity: &TestIdentity) -> ClientBuilder {
    let mut tcp_tls = tls_support::tls_settings();
    tcp_tls.alpn_protocols = vec![Box::from(&b"http/1.1"[..])];
    let profile = ClientProfile::new(tcp_tls).with_http3(h3_support::client_settings());
    Client::builder(profile).add_root_certificate_der(identity.root_der.clone())
}

fn assert_response_info(response: &Response<phantom::ResponseBody>, uri: &str) -> TestResult<()> {
    let info = response
        .extensions()
        .get::<ResponseInfo>()
        .ok_or("response omitted redirect metadata")?;
    assert_eq!(info.effective_uri().to_string(), uri);
    assert_eq!(info.redirects_followed(), 1);
    Ok(())
}

fn contains_header(head: &[u8], name: &[u8]) -> bool {
    head.split(|byte| *byte == b'\n').any(|line| {
        line.get(..name.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(name))
            && line.get(name.len()) == Some(&b':')
    })
}

async fn bounded<F>(future: F) -> TestResult<()>
where
    F: Future<Output = TestResult<()>>,
{
    timeout(TEST_TIMEOUT, future)
        .await
        .map_err(|elapsed| FixtureDeadline::new("redirect test exceeded its deadline", elapsed))?
}

// Only completed redirect responses permit a graceful peer disconnect here.
fn finish_h2_redirect(result: Result<(), ::http2::Error>) -> TestResult<()> {
    match result {
        Ok(()) => Ok(()),
        Err(error)
            if error.get_io().is_some_and(tls_support::is_peer_gone)
                || (error.is_remote()
                    && error.is_go_away()
                    && error.reason() == Some(::http2::Reason::NO_ERROR)) =>
        {
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}
