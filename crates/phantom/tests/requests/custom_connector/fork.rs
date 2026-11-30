use super::*;

use btls::{ssl::SslVerifyMode, x509::X509};
use phantom::SessionSharing;

use crate::support::client_certificate::ClientIdentity;

#[test]
fn ordinary_clients_reject_a_replacement_connector_before_opening() -> TestResult<()> {
    let client = Client::builder(ClientProfile::new(chrome::v154_tcp_tls())).build()?;
    let (replacement, _peers, calls) = connector();
    let error = client
        .fork_with_tcp_connector(SessionSharing::none(), replacement)
        .err()
        .ok_or("ordinary client accepted a connector override")?;
    assert_eq!(error.kind(), BuildErrorKind::InvalidPolicy);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(!client.is_closed());
    Ok(())
}

#[cfg(feature = "cookies")]
#[test]
fn replacement_forks_preserve_selected_cookie_sharing() -> TestResult<()> {
    let (original, _original_peers, original_calls) = connector();
    let (replacement, _replacement_peers, replacement_calls) = connector();
    let parent = builder(original).cookies().build()?;
    let shared = parent
        .fork_with_tcp_connector(SessionSharing::none().cookies(true), replacement.clone())?;
    let isolated = parent.fork_with_tcp_connector(SessionSharing::none(), replacement)?;
    shared
        .cookie_jar()
        .ok_or("shared jar missing")?
        .set_cookie(URL, "session=retained")?;
    assert_eq!(
        parent
            .cookie_jar()
            .ok_or("parent jar missing")?
            .request_value(URL)?
            .as_deref(),
        Some("session=retained")
    );
    assert_eq!(
        isolated
            .cookie_jar()
            .ok_or("isolated jar missing")?
            .request_value(URL)?,
        None
    );
    assert_eq!(original_calls.load(Ordering::SeqCst), 0);
    assert_eq!(replacement_calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn replacement_forks_keep_openers_pools_and_shutdown_independent() -> TestResult<()> {
    for (protocol, close_parent) in [
        (HttpProtocol::Http1, false),
        (HttpProtocol::Http1, true),
        (HttpProtocol::Http2, false),
        (HttpProtocol::Http2, true),
    ] {
        timeout(LIMIT, async {
            let (original, parent_peers, parent_calls) = connector();
            let (replacement, fork_peers, fork_calls) = connector();
            let parent = builder(original).build()?;
            let fork = parent.fork_with_tcp_connector(SessionSharing::none(), replacement)?;
            assert_eq!(parent_calls.load(Ordering::SeqCst), 0);
            assert_eq!(fork_calls.load(Ordering::SeqCst), 0);

            let caller = async {
                for _ in 0..2 {
                    get_reused(&parent, protocol).await?;
                    get_reused(&fork, protocol).await?;
                }
                assert_eq!(parent_calls.load(Ordering::SeqCst), 1);
                assert_eq!(fork_calls.load(Ordering::SeqCst), 1);
                let (closed, active) = if close_parent {
                    (&parent, &fork)
                } else {
                    (&fork, &parent)
                };
                closed.shutdown().await;
                assert!(closed.is_closed());
                assert!(!active.is_closed());
                get_reused(active, protocol).await?;
                assert_eq!(parent_calls.load(Ordering::SeqCst), 1);
                assert_eq!(fork_calls.load(Ordering::SeqCst), 1);
                active.shutdown().await;
                TestResult::Ok(())
            };
            let parent_peer =
                serve_reused(parent_peers, protocol, if close_parent { 2 } else { 3 });
            let fork_peer = serve_reused(fork_peers, protocol, if close_parent { 3 } else { 2 });
            tokio::try_join!(caller, parent_peer, fork_peer)?;
            TestResult::Ok(())
        })
        .await??;
    }
    Ok(())
}

async fn get_reused(client: &Client, protocol: HttpProtocol) -> TestResult<()> {
    let response = client.get_with_protocol(protocol, URL)?.send().await?;
    assert_eq!(
        response.into_body().collect_with_limit(2).await?.as_ref(),
        b"ok"
    );
    Ok(())
}

async fn serve_reused(
    mut peers: mpsc::Receiver<DuplexStream>,
    protocol: HttpProtocol,
    requests: usize,
) -> TestResult<()> {
    let mut stream = peers.recv().await.ok_or("custom connection missing")?;
    if protocol == HttpProtocol::Http2 {
        h2::accept_client_preface(&mut stream).await?;
    }
    for index in 0..requests {
        if protocol == HttpProtocol::Http2 {
            let stream_id = u32::try_from(2 * index + 1)?;
            h2::read_request_headers(&mut stream, stream_id).await?;
            h2::write_frame(&mut stream, 1, 4, stream_id, &[0x88]).await?;
            h2::write_frame(&mut stream, 0, 1, stream_id, b"ok").await?;
        } else {
            assert!(
                read_head(&mut stream)
                    .await?
                    .starts_with(b"GET /path HTTP/1.1\r\n")
            );
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await?;
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Opening {
    Exact(HttpProtocol),
    Negotiated,
    #[cfg(feature = "websocket")]
    WebSocket,
}

#[tokio::test]
async fn replacement_preserves_default_and_every_mapped_client_certificate() -> TestResult<()> {
    let server = TestIdentity::generate()?;
    let default = ClientIdentity::p256()?;
    let first = ClientIdentity::p256()?;
    let second = ClientIdentity::p256()?;
    let cases = [
        (Opening::Exact(HttpProtocol::Http1), false),
        (Opening::Negotiated, false),
        (Opening::Exact(HttpProtocol::Http2), true),
        (Opening::Negotiated, true),
        #[cfg(feature = "websocket")]
        (Opening::WebSocket, false),
    ];

    for (opening, http2) in cases {
        timeout(LIMIT, async {
            let (original, parent_peers, parent_calls) = connector();
            let (replacement, fork_peers, fork_calls) = connector();
            let parent = client_builder(&server, true)
                .tcp_connector(original)
                .client_certificate(default.certificate()?)
                .client_certificate_for("https://127.0.0.1:4311", first.certificate()?)
                .client_certificate_for("https://127.0.0.1:4312", second.certificate()?)
                .build()?;
            let fork = parent.fork_with_tcp_connector(SessionSharing::none(), replacement)?;
            let caller = async {
                for client in [&parent, &fork] {
                    for port in [4311, 4312, 4313] {
                        let url = format!("https://127.0.0.1:{port}/path");
                        let response = match opening {
                            Opening::Exact(protocol) => {
                                client.get_with_protocol(protocol, &url)?.send().await?
                            }
                            Opening::Negotiated => client.get(&url)?.send().await?,
                            #[cfg(feature = "websocket")]
                            Opening::WebSocket => {
                                client
                                    .websocket(&format!("wss://127.0.0.1:{port}/path"))?
                                    .connect()
                                    .await?;
                                continue;
                            }
                        };
                        assert_eq!(response.status(), http::StatusCode::NO_CONTENT);
                        assert_eq!(
                            response.into_body().collect_with_limit(0).await?.as_ref(),
                            b""
                        );
                    }
                }
                assert_eq!(parent_calls.load(Ordering::SeqCst), 3);
                assert_eq!(fork_calls.load(Ordering::SeqCst), 3);
                TestResult::Ok(())
            };
            let identities = [&first, &second, &default];
            tokio::try_join!(
                caller,
                serve_authenticated(parent_peers, &server, identities, opening, http2),
                serve_authenticated(fork_peers, &server, identities, opening, http2),
            )?;
            TestResult::Ok(())
        })
        .await??;
    }
    Ok(())
}

async fn serve_authenticated(
    mut peers: mpsc::Receiver<DuplexStream>,
    server: &TestIdentity,
    identities: [&ClientIdentity; 3],
    opening: Opening,
    http2: bool,
) -> TestResult<()> {
    for identity in identities {
        let mut acceptor = server.acceptor_builder(if http2 { H2_ALPN } else { H1_ALPN })?;
        acceptor
            .cert_store_mut()
            .add_cert(X509::from_der(&identity.authority_der)?)?;
        acceptor.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
        acceptor.set_session_id_context(b"custom-fork")?;
        let acceptor = acceptor.build();
        let peer = peers.recv().await.ok_or("TLS custom connection missing")?;
        let ssl = btls::ssl::Ssl::new(acceptor.context())?;
        let mut stream = tokio_btls::SslStream::new(ssl, peer)?;
        std::pin::Pin::new(&mut stream).accept().await?;
        let presented = stream
            .ssl()
            .peer_certificate()
            .ok_or("client certificate missing")?
            .to_der()?;
        assert_eq!(presented, identity.leaf_der);

        if http2 {
            h2::accept_client_preface(&mut stream).await?;
            h2::read_request_headers(&mut stream, 1).await?;
            h2::write_frame(&mut stream, 1, 5, 1, &[0x89]).await?;
        } else {
            let head = read_head(&mut stream).await?;
            match opening {
                #[cfg(feature = "websocket")]
                Opening::WebSocket => {
                    use crate::support::websocket::{header_value, websocket_accept};

                    let key = header_value(&head, "sec-websocket-key").ok_or("missing key")?;
                    let accept = websocket_accept(key);
                    stream.write_all(format!("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").as_bytes()).await?;
                    continue;
                }
                Opening::Exact(_) | Opening::Negotiated => {}
            }
            assert!(head.starts_with(b"GET /path HTTP/1.1\r\n"));
            stream.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await?;
        }
    }
    Ok(())
}
