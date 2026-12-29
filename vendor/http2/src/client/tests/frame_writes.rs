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

/// The transport writes a client makes when the opening is one write, a
/// WINDOW_UPDATE that follows the HEADERS frame of its stream shares that
/// frame's write, and every other frame is a write of its own.
fn writes_with_joined_stream_windows(frames: &[RawFrame]) -> Vec<usize> {
    let opening = PREFACE_LEN
        + frames[..2]
            .iter()
            .map(|f| HEAD_LEN + f.payload.len())
            .sum::<usize>();
    let mut writes = vec![opening];
    let mut headers_stream = None;
    for frame in &frames[2..] {
        let len = HEAD_LEN + frame.payload.len();
        if frame.kind == 8 && headers_stream == Some(frame.stream_id) {
            *writes.last_mut().expect("a HEADERS write") += len;
        } else {
            writes.push(len);
        }
        headers_stream = (frame.kind == 1).then_some(frame.stream_id);
    }
    writes
}

fn kinds(frames: &[RawFrame]) -> Vec<u8> {
    frames.iter().map(|frame| frame.kind).collect()
}

#[tokio::test]
async fn joined_stream_window_update_shares_the_write_of_its_headers() {
    timeout(Duration::from_secs(5), async {
        let (writes, frames) = upload(|builder| {
            builder
                .frame_writes(true)
                .join_stream_window_update(true)
                .max_send_data_frame_size(16_000)
                .initial_stream_window_target(Some(12_582_912));
        })
        .await;

        // SETTINGS, WINDOW_UPDATE, SETTINGS ACK, HEADERS, WINDOW_UPDATE, DATA.
        assert_eq!(kinds(&frames), [4, 8, 4, 1, 8, 0, 0, 0]);
        assert_eq!(frames[4].stream_id, frames[3].stream_id);
        let headers = HEAD_LEN + frames[3].payload.len();
        assert_eq!(
            writes,
            [
                PREFACE_LEN + 2 * HEAD_LEN + frames[0].payload.len() + 4,
                HEAD_LEN,
                headers + HEAD_LEN + 4,
                HEAD_LEN + 16_000,
                HEAD_LEN + 16_000,
                HEAD_LEN + 8_000,
            ]
        );
        assert_eq!(writes, writes_with_joined_stream_windows(&frames));
    })
    .await
    .expect("joined stream window test timed out");
}

#[tokio::test]
async fn headers_without_a_stream_window_update_are_a_write_of_their_own() {
    timeout(Duration::from_secs(5), async {
        let (writes, frames) = upload(|builder| {
            builder.frame_writes(true).join_stream_window_update(true);
        })
        .await;

        assert_eq!(kinds(&frames), [4, 8, 4, 1, 0, 0, 0]);
        let mut expected = vec![PREFACE_LEN + 2 * HEAD_LEN + frames[0].payload.len() + 4];
        expected.extend(frames[2..].iter().map(|f| HEAD_LEN + f.payload.len()));
        assert_eq!(writes, expected);
    })
    .await
    .expect("unjoined headers test timed out");
}

#[tokio::test]
async fn frame_writes_alone_keep_the_stream_window_update_in_its_own_write() {
    timeout(Duration::from_secs(5), async {
        let (writes, frames) = upload(|builder| {
            builder
                .frame_writes(true)
                .initial_stream_window_target(Some(12_582_912));
        })
        .await;

        assert_eq!(kinds(&frames), [4, 8, 4, 1, 8, 0, 0, 0]);
        let mut expected = vec![PREFACE_LEN + 2 * HEAD_LEN + frames[0].payload.len() + 4];
        expected.extend(frames[2..].iter().map(|f| HEAD_LEN + f.payload.len()));
        assert_eq!(writes, expected);
    })
    .await
    .expect("separate stream window test timed out");
}

#[tokio::test]
async fn joined_stream_window_update_follows_each_of_many_queued_requests() {
    const REQUESTS: usize = 24;
    timeout(Duration::from_secs(5), async {
        let (io, mut peer) = duplex(1 << 20);
        let writes = Arc::new(Mutex::new(Vec::new()));
        let io = Recorded {
            inner: io,
            writes: Arc::clone(&writes),
        };
        let mut builder = super::super::Builder::new();
        builder
            .initial_connection_window_size(1 << 20)
            .frame_writes(true)
            .join_stream_window_update(true)
            .initial_stream_window_target(Some(12_582_912));
        let (mut sender, connection) = builder
            .handshake::<_, Bytes>(io)
            .await
            .expect("client handshake failed");
        // Every request is queued before the connection writes any, and
        // together they are larger than the write buffer.
        let mut responses = Vec::new();
        for index in 0..REQUESTS {
            let request = Request::builder()
                .uri("https://example.com/")
                .header("x-fill", format!("{index:04}").repeat(1_000))
                .body(())
                .expect("request");
            responses.push(
                sender
                    .send_request(request, true)
                    .expect("request rejected"),
            );
        }
        let driver = tokio::spawn(connection);

        read_client_preface(&mut peer).await;
        let mut frames = Vec::new();
        for _ in 0..2 + 2 * REQUESTS {
            frames.push(read_raw_frame(&mut peer).await);
        }
        for request in frames[2..].chunks(2) {
            assert_eq!((request[0].kind, request[1].kind), (1, 8));
            assert_eq!(request[1].stream_id, request[0].stream_id);
        }
        let writes = writes.lock().expect("writes poisoned").clone();
        assert_eq!(writes.len(), 1 + REQUESTS);
        assert_eq!(writes, writes_with_joined_stream_windows(&frames));
        driver.abort();
    })
    .await
    .expect("many requests test timed out");
}
