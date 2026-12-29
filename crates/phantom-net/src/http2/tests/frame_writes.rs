//! How a profile's `Http2Writes` groups frames into transport writes.

use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use bytes::Bytes;
use http::Method;
use phantom_profile::{
    Http2Settings, Http2Writes,
    browser::{chrome, firefox},
};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex,
};

use super::{TestResult, bounded_peer_test};
use crate::{http2::Http2Connection, request::OriginForm};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const BODY_LEN: usize = 40_000;

/// Keeps a copy of every write the client hands to the transport.
struct Recorded {
    inner: DuplexStream,
    writes: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl AsyncRead for Recorded {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl AsyncWrite for Recorded {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let written = Pin::new(&mut self.inner).poll_write(context, bytes);
        if let Poll::Ready(Ok(length)) = written {
            self.writes
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .push(bytes[..length].to_vec());
        }
        written
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

/// A frame as `(type, stream, payload length)`.
type Frame = (u8, u32, usize);

async fn read_frame(peer: &mut DuplexStream) -> TestResult<(Frame, u8)> {
    let mut head = [0_u8; 9];
    peer.read_exact(&mut head).await?;
    let length = usize::from(head[0]) << 16 | usize::from(head[1]) << 8 | usize::from(head[2]);
    let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
    let mut payload = vec![0_u8; length];
    peer.read_exact(&mut payload).await?;
    Ok(((head[3], stream, length), head[4]))
}

async fn write_frame(
    peer: &mut DuplexStream,
    kind: u8,
    flags: u8,
    stream: u32,
    payload: &[u8],
) -> TestResult<()> {
    let length = u32::try_from(payload.len())?.to_be_bytes();
    let stream = stream.to_be_bytes();
    let head = [
        length[1], length[2], length[3], kind, flags, stream[0], stream[1], stream[2], stream[3],
    ];
    peer.write_all(&head).await?;
    peer.write_all(payload).await?;
    Ok(())
}

/// The frames in one write, which must hold whole frames only. The first
/// write also starts with the client preface.
fn frames_in(mut write: &[u8]) -> TestResult<Vec<Frame>> {
    if let Some(rest) = write.strip_prefix(PREFACE) {
        write = rest;
    }
    let mut frames = Vec::new();
    while !write.is_empty() {
        let head = write.get(..9).ok_or("a write ends inside a frame head")?;
        let length = usize::from(head[0]) << 16 | usize::from(head[1]) << 8 | usize::from(head[2]);
        let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
        frames.push((head[3], stream, length));
        write = write
            .get(9 + length..)
            .ok_or("a write ends inside a frame payload")?;
    }
    Ok(frames)
}

/// Uploads [`BODY_LEN`] bytes on one request, to a peer whose windows admit
/// them at once, and returns the frames of every write the client made.
async fn upload_writes(settings: &Http2Settings) -> TestResult<Vec<Vec<Frame>>> {
    let (client, mut peer) = duplex(1 << 20);
    let writes = Arc::new(Mutex::new(Vec::new()));
    let client = Recorded {
        inner: client,
        writes: Arc::clone(&writes),
    };
    let stream = settings.streams.first_stream_id;
    let server = async {
        let mut preface = [0_u8; 24];
        peer.read_exact(&mut preface).await?;
        assert_eq!(preface, PREFACE);
        // SETTINGS_INITIAL_WINDOW_SIZE and the connection window admit the body.
        write_frame(&mut peer, 4, 0, 0, &[0, 4, 0x01, 0, 0, 0]).await?;
        write_frame(&mut peer, 8, 0, 0, &(1_u32 << 24).to_be_bytes()).await?;
        loop {
            let ((kind, on, _), flags) = read_frame(&mut peer).await?;
            if kind == 0 && on == stream && flags & 1 == 1 {
                break;
            }
        }
        // `:status: 204` with END_STREAM and END_HEADERS.
        write_frame(&mut peer, 1, 5, stream, &[0x89]).await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(peer)
    };
    let request = async {
        let connection = Http2Connection::connect(client, settings).await?;
        let response = connection
            .send_request(
                Method::POST,
                "example.test",
                OriginForm::parse("/upload")?,
                Vec::new(),
                Some(Bytes::from(vec![b'R'; BODY_LEN])),
            )
            .await?;
        assert_eq!(response.status(), 204);
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(connection)
    };
    let (_peer, _connection) = tokio::try_join!(server, request)?;
    let writes = writes
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    writes.iter().map(|write| frames_in(write)).collect()
}

const SETTINGS: u8 = 4;
const WINDOW_UPDATE: u8 = 8;
const HEADERS: u8 = 1;
const DATA: u8 = 0;

fn kinds(write: &[Frame]) -> Vec<u8> {
    write.iter().map(|frame| frame.0).collect()
}

#[tokio::test]
async fn firefox_recipe_writes_headers_with_the_stream_window_update() -> TestResult<()> {
    bounded_peer_test(async {
        let settings = firefox::v157_http2();
        assert_eq!(
            settings.writes,
            Http2Writes::HeadersWithWindowUpdate {
                data_payload_limit: Some(16_000)
            }
        );
        let writes = upload_writes(&settings).await?;

        // Firefox 161 opens with 70 bytes: the preface, 24 bytes of
        // SETTINGS and the connection WINDOW_UPDATE.
        assert_eq!(writes[0], [(SETTINGS, 0, 24), (WINDOW_UPDATE, 0, 4)]);
        assert!(writes[1..].contains(&vec![(SETTINGS, 0, 0)]));
        let request: Vec<&Vec<Frame>> = writes
            .iter()
            .filter(|write| write.iter().any(|frame| frame.1 == 3))
            .collect();
        assert_eq!(kinds(request[0]), [HEADERS, WINDOW_UPDATE]);
        assert_eq!(request[0][1], (WINDOW_UPDATE, 3, 4));
        assert_eq!(
            request[1..],
            [
                &vec![(DATA, 3, 16_000)],
                &vec![(DATA, 3, 16_000)],
                &vec![(DATA, 3, 8_000)]
            ]
        );
        // Nothing else was written.
        assert_eq!(writes.len(), 2 + request.len());
        Ok(())
    })
    .await
}

#[tokio::test]
async fn chromium_recipe_writes_every_frame_after_the_opening_alone() -> TestResult<()> {
    bounded_peer_test(async {
        let writes = upload_writes(&chrome::v154_http2()).await?;

        assert_eq!(kinds(&writes[0]), [SETTINGS, WINDOW_UPDATE]);
        assert!(writes[1..].iter().all(|write| write.len() == 1));
        let data: Vec<usize> = writes[1..]
            .iter()
            .filter(|write| write[0].0 == DATA)
            .map(|write| write[0].2)
            .collect();
        assert_eq!(data, [16_375, 16_375, 7_250]);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn per_frame_writes_keep_the_stream_window_update_alone() -> TestResult<()> {
    bounded_peer_test(async {
        let mut settings = firefox::v157_http2();
        settings.writes = Http2Writes::PerFrame {
            data_payload_limit: Some(16_000),
        };
        let writes = upload_writes(&settings).await?;

        assert_eq!(writes[0], [(SETTINGS, 0, 24), (WINDOW_UPDATE, 0, 4)]);
        assert!(writes[1..].iter().all(|write| write.len() == 1));
        assert!(writes.contains(&vec![(WINDOW_UPDATE, 3, 4)]));
        Ok(())
    })
    .await
}
