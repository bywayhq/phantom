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
    catalog::{ProfileLayer, profile},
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
    let writes = upload_bytes(settings, BODY_LEN, false).await?;
    writes.iter().map(|write| frames_in(write)).collect()
}

/// As [`upload_writes`] for a body of `body_len` bytes, returning the bytes
/// of every write. With `page_first`, a GET request completes before the
/// upload, as a page load does, so the client has the peer's SETTINGS when
/// the upload starts.
async fn upload_bytes(
    settings: &Http2Settings,
    body_len: usize,
    page_first: bool,
) -> TestResult<Vec<Vec<u8>>> {
    let (client, mut peer) = duplex(1 << 20);
    let writes = Arc::new(Mutex::new(Vec::new()));
    let client = Recorded {
        inner: client,
        writes: Arc::clone(&writes),
    };
    let page = settings.streams.first_stream_id;
    let stream = if page_first { page + 2 } else { page };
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
            if page_first && kind == 1 && on == page {
                write_frame(&mut peer, 1, 5, page, &[0x89]).await?;
            }
        }
        // `:status: 204` with END_STREAM and END_HEADERS.
        write_frame(&mut peer, 1, 5, stream, &[0x89]).await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(peer)
    };
    let request = async {
        let connection = Http2Connection::connect(client, settings).await?;
        if page_first {
            let response = connection
                .send_request(
                    Method::GET,
                    "example.test",
                    OriginForm::parse("/start")?,
                    Vec::new(),
                    None,
                )
                .await?;
            assert_eq!(response.status(), 204);
        }
        let response = connection
            .send_request(
                Method::POST,
                "example.test",
                OriginForm::parse("/upload")?,
                Vec::new(),
                Some(Bytes::from(vec![b'R'; body_len])),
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
    Ok(writes)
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

#[tokio::test]
async fn safari_recipe_writes_data_frames_across_full_writes() -> TestResult<()> {
    bounded_peer_test(async {
        let settings = profile("safari-26-macos")?.instantiate(&[ProfileLayer::Http2])?;
        let settings = settings.http2().ok_or("missing HTTP/2")?;
        assert_eq!(
            settings.writes,
            Http2Writes::ContinuousData {
                data_payload_limit: Some(16_374)
            }
        );
        // The page load and upload of
        // `fixtures/http2/safari/18.5/macos-15.5-arm64/write-records.txt`.
        let writes = upload_bytes(settings, 100_000, true).await?;

        // Safari 18.5 opens with 70 bytes when its first HEADERS frame is
        // not ready: the preface, 24 bytes of SETTINGS and the connection
        // WINDOW_UPDATE.
        assert_eq!(writes[0].len(), 70);
        assert_eq!(
            frames_in(&writes[0])?,
            [(SETTINGS, 0, 24), (WINDOW_UPDATE, 0, 4)]
        );
        // The SETTINGS acknowledgement and each HEADERS frame are writes of
        // their own, and no other frame is sent before the upload's DATA.
        let data = writes.len() - 7;
        let mut control = Vec::new();
        for write in &writes[1..data] {
            let frames = frames_in(write)?;
            assert_eq!(frames.len(), 1);
            control.push((frames[0].0, frames[0].1));
        }
        control.sort_unstable();
        assert_eq!(control, [(HEADERS, 1), (HEADERS, 3), (SETTINGS, 0)]);
        assert_eq!(frames_in(&writes[data - 1])?[0].0, HEADERS);
        // Six DATA frames of 16,374 bytes and one of 1,756 leave as six
        // writes of 16,384 bytes and one of 1,759, as Safari's records do.
        let sizes: Vec<usize> = writes[data..].iter().map(Vec::len).collect();
        assert_eq!(
            sizes,
            [16_384, 16_384, 16_384, 16_384, 16_384, 16_384, 1_759]
        );
        assert_eq!(
            frames_in(&writes[data..].concat())?,
            [
                (DATA, 3, 16_374),
                (DATA, 3, 16_374),
                (DATA, 3, 16_374),
                (DATA, 3, 16_374),
                (DATA, 3, 16_374),
                (DATA, 3, 16_374),
                (DATA, 3, 1_756)
            ]
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn ios_safari_recipe_writes_as_the_macos_recipe_does() -> TestResult<()> {
    let settings = profile("safari-26-ios")?.instantiate(&[ProfileLayer::Http2])?;
    assert_eq!(
        settings.http2().ok_or("missing HTTP/2")?.writes,
        Http2Writes::ContinuousData {
            data_payload_limit: Some(16_374)
        }
    );
    Ok(())
}
