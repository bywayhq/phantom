use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::*;

/// Records the size of every write the client hands to the transport.
struct Recorded {
    inner: DuplexStream,
    writes: Arc<Mutex<Vec<usize>>>,
}

impl AsyncRead for Recorded {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Recorded {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let written = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(len)) = written {
            self.writes.lock().expect("writes poisoned").push(len);
        }
        written
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

const PREFACE_LEN: usize = 24;
const HEAD_LEN: usize = 9;

/// Uploads 40,000 bytes and returns the transport writes with the frames the
/// peer read: the opening SETTINGS and WINDOW_UPDATE, then every later frame
/// up to the end of the request.
async fn upload(configure: impl FnOnce(&mut super::super::Builder)) -> (Vec<usize>, Vec<RawFrame>) {
    // The transport holds every byte, so no write is cut short.
    let (io, mut peer) = duplex(1 << 20);
    let writes = Arc::new(Mutex::new(Vec::new()));
    let io = Recorded {
        inner: io,
        writes: Arc::clone(&writes),
    };
    let mut builder = super::super::Builder::new();
    builder.initial_connection_window_size(1 << 20);
    configure(&mut builder);
    let (mut sender, connection) = builder
        .handshake::<_, Bytes>(io)
        .await
        .expect("client handshake failed");
    let driver = tokio::spawn(connection);

    read_client_preface(&mut peer).await;
    let mut frames = vec![
        read_raw_frame(&mut peer).await,
        read_raw_frame(&mut peer).await,
    ];
    assert_eq!((frames[0].kind, frames[0].flags), (4, 0));
    assert_eq!(frames[1].kind, 8);
    // SETTINGS_INITIAL_WINDOW_SIZE and the connection window admit the body.
    write_raw_frame(&mut peer, 4, 0, 0, &[0, 4, 0, 0x10, 0, 0]).await;
    write_raw_frame(&mut peer, 8, 0, 0, &(1_u32 << 20).to_be_bytes()).await;
    write_raw_frame(&mut peer, 4, 1, 0, &[]).await;

    let request = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/upload")
        .body(())
        .expect("request");
    let (_response, mut send) = sender
        .send_request(request, false)
        .expect("request rejected");
    send.send_data(Bytes::from(vec![0_u8; 40_000]), true)
        .expect("body rejected");
    loop {
        let frame = read_raw_frame(&mut peer).await;
        let last = frame.kind == 0 && frame.flags & 1 == 1;
        frames.push(frame);
        if last {
            break;
        }
    }
    let writes = writes.lock().expect("writes poisoned").clone();
    driver.abort();
    (writes, frames)
}

#[tokio::test]
async fn frame_writes_send_the_opening_together_and_each_later_frame_alone() {
    timeout(Duration::from_secs(5), async {
        let (writes, frames) = upload(|builder| {
            builder.frame_writes(true).max_send_data_frame_size(16_375);
        })
        .await;

        let opening = PREFACE_LEN
            + frames[..2]
                .iter()
                .map(|f| HEAD_LEN + f.payload.len())
                .sum::<usize>();
        let mut expected = vec![opening];
        expected.extend(frames[2..].iter().map(|f| HEAD_LEN + f.payload.len()));
        assert_eq!(writes, expected);

        let data: Vec<usize> = frames
            .iter()
            .filter(|frame| frame.kind == 0)
            .map(|frame| frame.payload.len())
            .collect();
        assert_eq!(data, [16_375, 16_375, 7_250]);
    })
    .await
    .expect("frame writes test timed out");
}

#[tokio::test]
async fn default_writes_keep_the_preface_alone_and_whole_data_frames() {
    timeout(Duration::from_secs(5), async {
        let (writes, frames) = upload(|_| {}).await;

        assert_eq!(writes[0], PREFACE_LEN);
        let data: Vec<usize> = frames
            .iter()
            .filter(|frame| frame.kind == 0)
            .map(|frame| frame.payload.len())
            .collect();
        assert_eq!(data, [16_384, 16_384, 7_232]);
    })
    .await
    .expect("default writes test timed out");
}
