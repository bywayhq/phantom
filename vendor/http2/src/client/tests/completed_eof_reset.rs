use super::*;

#[tokio::test]
async fn completed_response_reset_after_eof_releases_stream() {
    timeout(Duration::from_secs(5), async {
        for body in [None, Some(b"ok".as_slice())] {
            let (io, mut peer) = duplex(16 * 1024);
            let (mut sender, connection) = super::super::handshake(io)
                .await
                .expect("client handshake failed");
            let driver = tokio::spawn(connection);
            accept_client_handshake(&mut peer).await;

            let (response, mut send) = sender
                .send_request(data_budget_request(), true)
                .expect("request rejected");
            read_request_headers(&mut peer, 1).await;
            write_raw_frame(&mut peer, 1, if body.is_some() { 4 } else { 5 }, 1, &[0x88]).await;
            if let Some(body) = body {
                write_raw_frame(&mut peer, 0, 1, 1, body).await;
            }
            assert_connection_open(&mut peer).await;
            let response = response.await.expect("response headers failed");
            assert_eq!(response.status(), StatusCode::OK);

            // Keep the completed receive handle unread until the actual driver
            // has observed connection EOF and cleared its protocol queues.
            drop(peer);
            if let Err(error) = driver.await.expect("client driver panicked") {
                assert!(error.is_io(), "unexpected driver failure: {error:?}");
            }
            assert_eq!(sender.num_active_streams(), 0);
            assert_eq!(sender.num_wired_streams(), 1);

            send.send_reset(crate::Reason::CANCEL);
            drop(response);
            drop(send);
            assert_eq!(
                sender.num_wired_streams(),
                0,
                "late cancellation retained a completed stream after connection EOF"
            );
            drop(sender);
        }
    })
    .await
    .expect("completed response EOF reset test timed out");
}

#[tokio::test]
async fn accepted_stream_cancellation_after_graceful_goaway_sends_reset() {
    timeout(Duration::from_secs(5), async {
        for pending_upload in [false, true] {
            let (io, mut peer) = duplex(16 * 1024);
            let (mut sender, connection) = super::super::handshake(io)
                .await
                .expect("client handshake failed");
            let driver = tokio::spawn(connection);
            accept_client_handshake(&mut peer).await;

            // Hold any request DATA until the peer grants stream capacity.
            write_raw_frame(&mut peer, 4, 0, 0, &[0, 4, 0, 0, 0, 0]).await;
            assert_connection_open(&mut peer).await;
            let end_request = !pending_upload;
            let (response, mut send) = sender
                .send_request(data_budget_request(), end_request)
                .expect("request rejected");
            let headers = read_raw_frame(&mut peer).await;
            assert_eq!((headers.kind, headers.stream_id), (1, 1));
            assert_eq!(headers.flags & 5, 4 | u8::from(end_request));

            write_raw_frame(&mut peer, 1, 4 | u8::from(pending_upload), 1, &[0x88]).await;
            let response = response.await.expect("response headers failed");
            assert_eq!(response.body().is_end_stream(), pending_upload);
            if pending_upload {
                send.send_data(Bytes::from_static(b"request body"), true)
                    .expect("final request DATA should queue");
                assert_eq!(send.capacity(), 0);
            }

            write_raw_frame(&mut peer, 7, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 0]).await;
            // The PING ACK proves the driver processed GOAWAY before CANCEL.
            assert_connection_open(&mut peer).await;
            assert_eq!(sender.num_active_streams(), 1);
            send.send_reset(crate::Reason::CANCEL);

            timeout(Duration::from_secs(2), async {
                loop {
                    let frame = read_raw_frame(&mut peer).await;
                    if frame.kind == 3 {
                        assert_eq!(frame.stream_id, 1);
                        assert_eq!(
                            frame.payload,
                            u32::from(crate::Reason::CANCEL).to_be_bytes()
                        );
                        return;
                    }
                    assert_ne!(frame.kind, 0, "client sent cancelled request DATA");
                    assert_ne!(frame.kind, 7, "client closed before sending CANCEL");
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!("missing CANCEL after GOAWAY (pending upload: {pending_upload})")
            });

            drop((response, send, sender));
            drop(peer);
            if let Err(error) = driver.await.expect("client driver panicked") {
                assert!(error.is_io(), "unexpected driver failure: {error:?}");
            }
        }
    })
    .await
    .expect("accepted GOAWAY cancellation test timed out");
}
