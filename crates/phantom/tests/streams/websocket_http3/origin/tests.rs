use std::{error::Error, future::Future, io};

use rustls::pki_types::CertificateDer;

use super::*;
use crate::support::tunnel_proxy::connection_peer::FixtureFailures;

struct Peer {
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.connection.close(0_u32.into(), b"test peer cleanup");
        self.endpoint.close(0_u32.into(), b"test peer cleanup");
    }
}

impl Peer {
    async fn connect(identity: &TestIdentity, address: SocketAddr) -> TestResult<Self> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(identity.root_der.clone()))?;
        let mut tls = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::ring::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .expect("ring supports the default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
        let mut endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            phantom_testkit::udp::bind("127.0.0.1:0".parse()?)?,
            Arc::new(quinn::TokioRuntime),
        )?;
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        let connection = endpoint.connect(address, "127.0.0.1")?.await?;
        Ok(Self {
            endpoint,
            connection,
        })
    }
}

async fn ready(origin: &Origin, streams: usize) -> TestResult<()> {
    timeout(CLEANUP_TIMEOUT, async {
        loop {
            if origin.connections() == 1 && lock(&origin.log).streams == streams {
                return Ok::<_, Box<dyn Error + Send + Sync>>(());
            }
            tokio::task::yield_now().await;
        }
    })
    .await?
}

async fn released(address: SocketAddr) -> TestResult<()> {
    timeout(CLEANUP_TIMEOUT, async {
        loop {
            match phantom_testkit::udp::bind(address) {
                Ok(socket) => {
                    assert_eq!(socket.local_addr()?, address);
                    return Ok::<_, Box<dyn Error + Send + Sync>>(());
                }
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                    tokio::time::sleep(POLL_INTERVAL).await;
                }
                Err(error) => return Err(error.into()),
            }
        }
    })
    .await?
}

async fn bounded(future: impl Future<Output = TestResult<()>>) -> TestResult<()> {
    timeout(Duration::from_secs(20), future).await?
}

#[tokio::test]
async fn dropping_origin_closes_original_connection_and_partial_request() -> TestResult<()> {
    bounded(async {
        let identity = TestIdentity::generate()?;
        let origin = Origin::spawn(&identity, Behavior::ECHO)?;
        let address = origin.address;
        let peer = Peer::connect(&identity, address).await?;
        let (mut send, _recv) = peer.connection.open_bi().await?;
        send.write_all(&[HEADERS_FRAME as u8, 0x40]).await?;
        ready(&origin, 1).await?;

        drop(origin);
        let closed = peer.connection.closed().await;
        assert!(
            matches!(closed, quinn::ConnectionError::ApplicationClosed(close)
            if close.error_code.into_inner() == 0)
        );
        released(address).await
    })
    .await
}

#[tokio::test]
async fn interrupted_finish_keeps_caller_and_original_accepted_connection() -> TestResult<()> {
    bounded(async {
        let identity = TestIdentity::generate()?;
        let mut origin = Origin::spawn(&identity, Behavior::ECHO)?;
        let address = origin.address;
        let peer = Peer::connect(&identity, address).await?;
        ready(&origin, 0).await?;
        let primary = Box::new(io::Error::new(io::ErrorKind::PermissionDenied, "caller failed"));
        let original = (&*primary) as *const io::Error;
        {
            let finishing = origin.finish(Err(primary));
            tokio::pin!(finishing);
            assert!(futures_util::poll!(&mut finishing).is_pending());
        }
        assert!(origin.task.is_some());

        let error = origin.finish(Ok(())).await.err().ok_or("cleanup lost the caller failure")?;
        assert!(std::ptr::eq(
            error.downcast_ref::<io::Error>().ok_or("caller cause changed type")?,
            original
        ));
        assert!(origin.task.is_none());
        assert!(matches!(peer.connection.closed().await,
            quinn::ConnectionError::ApplicationClosed(close) if close.error_code.into_inner() == 0));
        released(address).await
    })
    .await
}

#[tokio::test]
async fn oversized_and_truncated_frame_lengths_keep_original_parser_and_caller_causes()
-> TestResult<()> {
    for (header, oversized) in [
        (
            vec![1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            true,
        ),
        (vec![1, 0x40], false),
    ] {
        bounded(async {
            let identity = TestIdentity::generate()?;
            let mut origin = Origin::spawn(&identity, Behavior::ECHO)?;
            let address = origin.address;
            let peer = Peer::connect(&identity, address).await?;
            let (mut send, _recv) = peer.connection.open_bi().await?;
            send.write_all(&header).await?;
            send.finish()?;
            // The original request fails and closes its connection before cleanup.
            peer.connection.closed().await;
            let primary = Box::new(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "caller failed",
            ));
            let original = (&*primary) as *const io::Error;
            let error = origin
                .finish(Err(primary))
                .await
                .err()
                .ok_or("cleanup lost both causes")?;
            let failures = error
                .downcast_ref::<FixtureFailures>()
                .ok_or("cleanup did not retain grouped causes")?;
            assert!(std::ptr::eq(
                failures
                    .primary
                    .downcast_ref::<io::Error>()
                    .ok_or("caller cause changed type")?,
                original
            ));
            let ending = failures
                .cleanup
                .downcast_ref::<Ending>()
                .ok_or("parser ending changed type")?;
            let cause = ending
                .source()
                .ok_or("parser ending lost its original cause")?;
            if oversized {
                let cause = cause
                    .downcast_ref::<io::Error>()
                    .ok_or("frame-bound cause changed type")?;
                assert_eq!(cause.kind(), io::ErrorKind::InvalidData);
                assert_eq!(cause.to_string(), "HTTP/3 origin frame bound exceeded");
            } else {
                assert!(cause.downcast_ref::<quinn::ReadExactError>().is_some());
            }
            assert!(origin.task.is_none());
            released(address).await
        })
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn unexpected_reset_and_stop_codes_keep_their_typed_ending_and_caller_cause() -> TestResult<()>
{
    const WRONG_CODE: u32 = 0x10f;

    for reset in [true, false] {
        bounded(async {
            let identity = TestIdentity::generate()?;
            let mut origin = Origin::spawn(&identity, Behavior::answering(Answer::Withhold))?;
            let address = origin.address;
            let peer = Peer::connect(&identity, address).await?;
            let (mut send, mut recv) = peer.connection.open_bi().await?;
            let authority = address.to_string();
            write_headers(
                &mut send,
                &[
                    (":method", "CONNECT"),
                    (":protocol", "websocket"),
                    (":scheme", "https"),
                    (":authority", &authority),
                    (":path", "/wrong-code"),
                    ("sec-websocket-version", "13"),
                ],
            )
            .await?;
            timeout(CLEANUP_TIMEOUT, async {
                while origin.requests().is_empty() {
                    tokio::task::yield_now().await;
                }
            })
            .await?;
            assert_eq!(origin.methods(), ["CONNECT"]);

            if reset {
                send.reset(WRONG_CODE.into())?;
            } else {
                recv.stop(WRONG_CODE.into())?;
                send.finish()?;
            }
            // The wrong code fails its original worker before caller cleanup.
            let closed = peer.connection.closed().await;
            assert!(
                matches!(closed, quinn::ConnectionError::ApplicationClosed(close)
                if close.error_code.into_inner() == 0)
            );

            let primary = Box::new(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "caller failed after the peer's wrong code",
            ));
            let original = (&*primary) as *const io::Error;
            let error = origin
                .finish(Err(primary))
                .await
                .err()
                .ok_or("cleanup lost both causes")?;
            let failures = error
                .downcast_ref::<FixtureFailures>()
                .ok_or("cleanup did not retain grouped causes")?;
            assert!(std::ptr::eq(
                failures
                    .primary
                    .downcast_ref::<io::Error>()
                    .ok_or("caller cause changed type")?,
                original
            ));
            if reset {
                assert_eq!(
                    failures
                        .cleanup
                        .downcast_ref::<Ending>()
                        .ok_or("RESET ending changed type")?,
                    &Ending::Reset(u64::from(WRONG_CODE))
                );
                assert_eq!(
                    lock(&origin.log).endings,
                    [Ending::Reset(u64::from(WRONG_CODE))]
                );
            } else {
                assert_eq!(
                    failures
                        .cleanup
                        .downcast_ref::<SendEnding>()
                        .ok_or("STOP ending changed type")?,
                    &SendEnding::Stopped(u64::from(WRONG_CODE))
                );
                assert_eq!(lock(&origin.log).endings, [Ending::Finished]);
                assert_eq!(
                    lock(&origin.log).send_endings,
                    [SendEnding::Stopped(u64::from(WRONG_CODE))]
                );
            }
            assert!(origin.task.is_none());
            released(address).await
        })
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn websocket_frame_length_and_partial_eof_are_errors_before_payload_allocation()
-> TestResult<()> {
    for wire in [
        vec![0x81, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        vec![0x81],
    ] {
        let mut input = wire.as_slice();
        let error = read_client_frame(&mut input)
            .await
            .err()
            .ok_or("malformed frame was accepted")?;
        assert!(matches!(
            error.kind(),
            io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
        ));
    }
    let wire = [0x81, 0x81, 1, 2, 3, 4, b'a' ^ 1];
    let mut input = wire.as_slice();
    let frame = read_client_frame(&mut input)
        .await?
        .ok_or("healthy masked frame was lost")?;
    assert_eq!(frame.payload, b"a");
    assert!(read_client_frame(&mut input).await?.is_none());
    Ok(())
}
