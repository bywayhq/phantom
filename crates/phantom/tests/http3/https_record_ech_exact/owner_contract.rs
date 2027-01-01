use std::{future::poll_fn, net::Ipv4Addr, time::Duration};

use http::{StatusCode, Version};
use http_body_util::BodyExt;
use phantom::{Client, HttpProtocol, ResponseInfo};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::oneshot,
    task::AbortHandle,
    time::timeout,
};
use tokio_btls::SslStream;

use super::{
    H1_ALPN, ORIGIN_NAME, Observed, Opening, Origin, Replayed, TEST_ECH_KEYS, TestResult,
    ech_acceptor, origin_identity,
};
use crate::support::{tls::is_peer_gone, tunnel_proxy::connection_peer::finish_with_cleanup};

const CONTROL_TIMEOUT: Duration = Duration::from_secs(2);

pub(super) struct OriginObservation {
    pub(super) pending_handshake: Option<oneshot::Sender<()>>,
    destroyed: Option<oneshot::Sender<()>>,
}

impl Drop for OriginObservation {
    fn drop(&mut self) {
        if let Some(destroyed) = self.destroyed.take() {
            // The receiver can disappear when the controlling test is cancelled.
            let _ = destroyed.send(());
        }
    }
}

pub(super) async fn observe_pending_handshake(
    handshake: impl Future<Output = TestResult<(Observed, Option<SslStream<Replayed>>)>>,
    pending: oneshot::Sender<()>,
) -> TestResult<(Observed, Option<SslStream<Replayed>>)> {
    let mut handshake = Box::pin(handshake);
    let mut pending = Some(pending);
    poll_fn(|context| {
        let result = handshake.as_mut().poll(context);
        if result.is_pending()
            && let Some(pending) = pending.take()
        {
            // Backup cleanup may cancel the receiver while this worker is stopping.
            let _ = pending.send(());
        }

        result
    })
    .await
}

struct OriginBackup {
    abort: AbortHandle,
}

impl Drop for OriginBackup {
    fn drop(&mut self) {
        self.abort.abort();
    }
}

struct DrivenOrigin {
    origin: Origin,
    client: Client,
    held_handshake: TcpStream,
    destroyed: oneshot::Receiver<()>,
    backup: OriginBackup,
}

#[derive(Debug)]
struct NormalFinishDeadline(tokio::time::error::Elapsed);

impl std::fmt::Display for NormalFinishDeadline {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("exact ECH normal finish did not stop its pending handshake")
    }
}

impl std::error::Error for NormalFinishDeadline {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

enum StopOwner {
    Abandon,
    Abort,
}

#[tokio::test]
async fn abandoning_an_origin_stops_its_actual_pending_handshake() -> TestResult<()> {
    observe_owner_destruction(StopOwner::Abandon).await
}

#[tokio::test]
async fn explicitly_aborting_an_origin_destroys_its_actual_pending_handshake() -> TestResult<()> {
    observe_owner_destruction(StopOwner::Abort).await
}

#[tokio::test]
async fn finishing_an_origin_stops_its_actual_pending_handshake() -> TestResult<()> {
    timeout(Duration::from_secs(16), async {
        let DrivenOrigin {
            origin,
            client,
            mut held_handshake,
            mut destroyed,
            backup,
        } = driven_origin().await?;

        // Borrowing keeps the actual owner alive when the watchdog expires.
        let mut finish = Box::pin(origin.finish());
        let finished = timeout(CONTROL_TIMEOUT, &mut finish).await;
        let finished_before_backup = finished.is_ok();
        let primary: TestResult<()> = match finished {
            Ok(result) => result.map(|_| ()),
            Err(elapsed) => Err(Box::new(NormalFinishDeadline(elapsed))),
        };

        let observations: TestResult<()> = if finished_before_backup {
            async {
                timeout(CONTROL_TIMEOUT, &mut destroyed).await??;
                let closed = timeout(CONTROL_TIMEOUT, held_handshake.read(&mut [0_u8; 1])).await?;

                match closed {
                    Ok(0) => Ok(()),
                    Err(error) if is_peer_gone(&error) => Ok(()),
                    Ok(_) => Err("origin sent unexpected data instead of closing".into()),
                    Err(error) => Err(error.into()),
                }
            }
            .await
        } else {
            Ok(())
        };
        let primary = finish_with_cleanup(primary, observations);

        backup.abort.abort();
        let cleanup = if finished_before_backup {
            Ok(())
        } else {
            let joined: TestResult<()> = match timeout(CONTROL_TIMEOUT, &mut finish).await {
                Ok(Ok(_)) => Ok(()),
                Ok(Err(error))
                    if error
                        .downcast_ref::<tokio::task::JoinError>()
                        .is_some_and(tokio::task::JoinError::is_cancelled) =>
                {
                    Ok(())
                }
                Ok(Err(error)) => Err(error),
                Err(elapsed) => Err(elapsed.into()),
            };
            let destruction: TestResult<()> = async {
                timeout(CONTROL_TIMEOUT, &mut destroyed).await??;
                Ok(())
            }
            .await;

            finish_with_cleanup(joined, destruction)
        };

        drop(finish);
        drop(held_handshake);
        drop(client);
        finish_with_cleanup(primary, cleanup)
    })
    .await?
}

async fn observe_owner_destruction(stop: StopOwner) -> TestResult<()> {
    timeout(Duration::from_secs(12), async {
        let DrivenOrigin {
            origin,
            client,
            mut held_handshake,
            mut destroyed,
            backup,
        } = driven_origin().await?;
        if matches!(stop, StopOwner::Abort) {
            backup.abort.abort();
        }

        drop(origin);
        let before_backup = timeout(CONTROL_TIMEOUT, &mut destroyed).await;
        let socket_closed = if matches!(&before_backup, Ok(Ok(()))) {
            Some(timeout(CONTROL_TIMEOUT, held_handshake.read(&mut [0_u8; 1])).await)
        } else {
            None
        };

        backup.abort.abort();
        if before_backup.is_err() {
            timeout(CONTROL_TIMEOUT, &mut destroyed).await??;
        }

        let destroyed_before_backup = match before_backup {
            Ok(result) => {
                result?;
                true
            }
            Err(_) => false,
        };
        assert!(
            destroyed_before_backup,
            "exact ECH origin outlived its abandoned owner during an active handshake"
        );

        let closed = socket_closed.ok_or("origin socket closure was not observed")??;
        match closed {
            Ok(0) => {}
            Err(error) if is_peer_gone(&error) => {}
            Ok(_) => return Err("origin sent unexpected data instead of closing".into()),
            Err(error) => return Err(error.into()),
        }

        drop(held_handshake);
        drop(client);
        Ok(())
    })
    .await?
}

async fn driven_origin() -> TestResult<DrivenOrigin> {
    let identity = origin_identity()?;
    let acceptor = ech_acceptor(&identity, H1_ALPN, 1, &TEST_ECH_KEYS[0])?;
    let client = Client::builder(Opening::profile(false))
        .add_root_certificate_der(identity.root_der.clone())
        .resolve(ORIGIN_NAME, [Ipv4Addr::LOCALHOST.into()])
        .build()?;
    let (pending, wait_for_pending) = oneshot::channel();
    let (destroyed, wait_for_destruction) = oneshot::channel();
    let origin = Origin::spawn_observed(
        acceptor,
        vec![Opening::Http1; 2],
        Some(OriginObservation {
            pending_handshake: Some(pending),
            destroyed: Some(destroyed),
        }),
    )
    .await?;
    let backup = OriginBackup {
        abort: origin.task.abort_handle(),
    };

    let response = client
        .get(&format!(
            "https://{ORIGIN_NAME}:{}/owner-ready",
            origin.port
        ))?
        .protocol(HttpProtocol::Http1)
        .send()
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.version(), Version::HTTP_11);
    assert_eq!(
        response
            .extensions()
            .get::<ResponseInfo>()
            .map(ResponseInfo::protocol),
        Some(HttpProtocol::Http1)
    );
    assert_eq!(response.into_body().collect().await?.to_bytes(), "ok");

    let mut held_handshake = TcpStream::connect(origin.address()).await?;
    held_handshake.write_all(&[0x16]).await?;
    timeout(CONTROL_TIMEOUT, wait_for_pending).await??;

    Ok(DrivenOrigin {
        origin,
        client,
        held_handshake,
        destroyed: wait_for_destruction,
        backup,
    })
}
