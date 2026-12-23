//! Response projection and exclusive body-read ownership.

use super::{Execution, Global, MAX_CHUNK, MAX_METADATA, Outcome, State, Target, UploadPermit};
use crate::{
    client::Header,
    error::Failure,
    policy::{RedirectHistory, coding_name},
    upload::Upload,
};
use http_body::Body;
use http_body_util::BodyExt;
use phantom::{Bytes, ResponseBody};
use std::sync::{
    Mutex, MutexGuard,
    atomic::{AtomicBool, Ordering},
};
use tokio::sync::Notify;

pub(super) enum Stream {
    Body {
        body: Box<ResponseBody>,
        pending: Bytes,
    },
    Events(Box<phantom::SseStream>),
}
pub(super) struct BodyOwner {
    pub(super) client: u64,
    pub(super) stream: Mutex<Option<Stream>>,
    pub(super) closed: AtomicBool,
    pub(super) busy: AtomicBool,
    pub(super) changed: Notify,
    pub(super) _upload: Option<UploadPermit>,
    pub(super) stream_upload: Option<std::sync::Arc<Upload>>,
}
impl BodyOwner {
    pub(super) fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.changed.notify_waiters();
    }
}

pub(super) enum BodyRead {
    Chunk { maximum: usize, buffered: bool },
    Event,
}

impl BodyRead {
    pub(super) fn start(
        self,
        global: &'static Global,
        mut state: MutexGuard<'_, State>,
        body: u64,
    ) -> Result<Execution, Failure> {
        let closed = match self {
            Self::Chunk { maximum, buffered } => {
                let limit = if buffered {
                    super::MAX_BUFFERED_READ
                } else {
                    MAX_CHUNK
                };
                if maximum == 0 || maximum > limit {
                    return Err(Failure::new("chunk_size"));
                }
                "body_closed"
            }
            Self::Event => "sse_closed",
        };
        let owner = state
            .bodies
            .get(&body)
            .cloned()
            .ok_or_else(|| Failure::new(closed))?;

        // An event stays outstanding until Go acknowledges its completion, even
        // after the asynchronous read has released the stream.
        if matches!(self, Self::Event)
            && state
                .operations
                .values()
                .any(|operation| matches!(operation.target, Target::Read(id) if id == body))
        {
            return Err(Failure::new("concurrent_body_read"));
        }

        let (id, cancel) = state.reserve(Target::Read(body))?;
        if owner
            .busy
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            state.operations.remove(&id);
            return Err(Failure::new("concurrent_body_read"));
        }
        let lease = ReadLease {
            owner,
            stream: None,
            restored: false,
        };
        drop(state);

        global.spawn(id, cancel, async move {
            match self {
                Self::Chunk { maximum, buffered } => {
                    lease.read(maximum, buffered).await.map(Outcome::Read)
                }
                Self::Event => lease.next_event().await.map(Outcome::Event),
            }
        });
        Ok(Execution::Operation(id))
    }
}

pub(super) struct ReadLease {
    pub(super) owner: std::sync::Arc<BodyOwner>,
    pub(super) stream: Option<Stream>,
    pub(super) restored: bool,
}
impl Drop for ReadLease {
    fn drop(&mut self) {
        if !self.restored {
            self.owner.close();
        }
        self.owner.busy.store(false, Ordering::SeqCst);
    }
}
impl ReadLease {
    async fn read(mut self, maximum: usize, buffered: bool) -> Result<ReadResult, Failure> {
        self.stream = self
            .owner
            .stream
            .lock()
            .map_err(|_| Failure::new("internal"))?
            .take();
        let Some(stream) = self.stream.as_mut() else {
            return Ok(ReadResult::End(
                ReadData::default(),
                phantom::ResponseTrailers::Unavailable,
            ));
        };
        let changed = self.owner.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        if self.owner.closed.load(Ordering::SeqCst) {
            return Err(Failure::new("body_closed"));
        }
        let Stream::Body { body, pending } = stream else {
            return Err(Failure::new("body_type"));
        };
        let next = async {
            if !fill_pending(body, pending).await? {
                return Ok::<_, Failure>((ReadData::default(), true));
            }
            let first = ReadData::One(pending.split_to(maximum.min(pending.len())));
            // Streaming reads must return even when the next frame stalls.
            if !buffered {
                return Ok((first, false));
            }
            // ReadAll needs EOF even for an exact fit. Keep any next frame for
            // the following read without consuming bytes beyond this batch.
            if !fill_pending(body, pending).await? {
                return Ok((first, true));
            }
            if first.len() == maximum {
                return Ok((first, false));
            }
            let mut batch = first;
            let mut remaining = maximum - batch.len();
            loop {
                let chunk = pending.split_to(remaining.min(pending.len()));
                remaining -= chunk.len();
                batch.push(chunk, maximum);
                if !fill_pending(body, pending).await? {
                    return Ok((batch, true));
                }
                if remaining == 0 {
                    return Ok((batch, false));
                }
            }
        };
        let (bytes, eof) = tokio::select! {
            biased;
            () = &mut changed => return Err(Failure::new("body_closed")),
            result = next => result.map_err(|error| match &self.owner.stream_upload {
                Some(upload) => upload.failure(error),
                None => error,
            })?,
        };
        if !eof {
            let mut slot = self
                .owner
                .stream
                .lock()
                .map_err(|_| Failure::new("internal"))?;
            if !self.owner.closed.load(Ordering::SeqCst) {
                *slot = self.stream.take();
                self.restored = true;
            }
        }
        if eof {
            let Some(Stream::Body { body, .. }) = self.stream.take() else {
                return Err(Failure::new("internal"));
            };
            Ok(ReadResult::End(bytes, (*body).into_trailers()))
        } else {
            Ok(ReadResult::Data(bytes))
        }
    }
}

async fn fill_pending(body: &mut ResponseBody, pending: &mut Bytes) -> Result<bool, Failure> {
    while pending.is_empty() {
        let Some(frame) = body.frame().await else {
            return Ok(false);
        };
        if let Ok(data) = frame
            .map_err(|error| {
                crate::multipart::request_failure(&error).unwrap_or_else(|| Failure::from(error))
            })?
            .into_data()
        {
            *pending = data;
        }
    }
    Ok(true)
}

pub(super) struct Head {
    pub(super) status: u16,
    pub(super) protocol: &'static str,
    pub(super) effective_url: String,
    pub(super) redirects_followed: usize,
    pub(super) connection_setup_retries: usize,
    pub(super) decoded_content_codings: Vec<&'static str>,
    pub(super) redirect_history: Option<RedirectHistory>,
    pub(super) headers: Vec<Header>,
    pub(super) body: std::sync::Arc<BodyOwner>,
}

pub(super) fn metadata<B>(response: &http::Response<B>) -> Result<super::CompletedHead, Failure> {
    let info = response
        .extensions()
        .get::<phantom::ResponseInfo>()
        .ok_or_else(|| Failure::new("response_info_unavailable"))?;
    let effective_url = info.effective_uri().to_string();
    let redirects_followed = info.redirects_followed();
    let connection_setup_retries = info.retries_performed();
    let decoded_content_codings = info
        .decoded_content_codings()
        .iter()
        .copied()
        .map(coding_name)
        .collect();
    let redirect_history = response
        .extensions()
        .get::<phantom::RedirectHistory>()
        .map(|history| RedirectHistory::capture(history, MAX_METADATA))
        .transpose()?;
    let fields = response
        .extensions()
        .get::<phantom::OrderedResponseHeaders>()
        .ok_or_else(|| Failure::new("ordered_headers_unavailable"))?;
    let size = fields.iter().try_fold(0usize, |size, field| {
        size.checked_add(field.name().len())?
            .checked_add(field.value().len())
    });
    if fields.iter().count() > 256 || size.is_none_or(|size| size > 32 * 1024) {
        return Err(Failure::new("response_headers_limit"));
    }
    let headers = fields
        .iter()
        .map(|field| Header {
            name: field.name().to_owned(),
            value: field.value().to_vec(),
            sensitive: field.is_sensitive(),
        })
        .collect();
    let protocol = match response.version() {
        http::Version::HTTP_11 => "h1",
        http::Version::HTTP_2 => "h2",
        http::Version::HTTP_3 => "h3",
        _ => "unknown",
    };
    let status = response.status().as_u16();
    Ok(super::CompletedHead {
        body: 0,
        status,
        protocol,
        effective_url,
        redirects_followed,
        connection_setup_retries,
        decoded_content_codings,
        redirect_history,
        headers,
    })
}

pub(super) fn response_head(
    response: http::Response<ResponseBody>,
    client: u64,
    upload: UploadPermit,
    stream_upload: Option<std::sync::Arc<Upload>>,
    events: Option<super::sse::Limits>,
) -> Result<Head, Failure> {
    let super::CompletedHead {
        status,
        protocol,
        effective_url,
        redirects_followed,
        connection_setup_retries,
        decoded_content_codings,
        redirect_history,
        headers,
        ..
    } = metadata(&response)?;
    if response.body().is_end_stream()
        && let Some(upload) = &stream_upload
    {
        upload.close();
    }
    let stream = match events {
        Some(limits) => Stream::Events(Box::new(
            phantom::SseStream::from_response_with_limits(response, limits.core()?)
                .map_err(|error| super::sse::failure(&error))?
                .into_body(),
        )),
        None => Stream::Body {
            body: Box::new(response.into_body()),
            pending: Bytes::new(),
        },
    };
    let owner = std::sync::Arc::new(BodyOwner {
        client,
        stream: Mutex::new(Some(stream)),
        closed: AtomicBool::new(false),
        busy: AtomicBool::new(false),
        changed: Notify::new(),
        _upload: Some(upload),
        stream_upload,
    });
    Ok(Head {
        status,
        protocol,
        effective_url,
        redirects_followed,
        connection_setup_retries,
        decoded_content_codings,
        redirect_history,
        headers,
        body: owner,
    })
}
pub(super) enum ReadResult {
    Data(ReadData),
    End(ReadData, phantom::ResponseTrailers),
}

// Retain common multi-frame reads until the ABI copies them into Go. Bound
// the number of pinned backing allocations even for one-byte frames.
const MAX_READ_FRAMES: usize = 16;

pub(crate) enum ReadData {
    One(Bytes),
    Frames(Vec<Bytes>),
    Packed(Vec<u8>),
}

impl Default for ReadData {
    fn default() -> Self {
        Self::One(Bytes::new())
    }
}

impl ReadData {
    fn push(&mut self, chunk: Bytes, maximum: usize) {
        match self {
            Self::One(first) => *self = Self::Frames(vec![std::mem::take(first), chunk]),
            Self::Frames(frames) if frames.len() < MAX_READ_FRAMES => frames.push(chunk),
            Self::Frames(frames) => {
                let mut packed = Vec::with_capacity(maximum);
                for frame in frames {
                    packed.extend_from_slice(frame);
                }
                packed.extend_from_slice(&chunk);
                *self = Self::Packed(packed);
            }
            Self::Packed(packed) => packed.extend_from_slice(&chunk),
        }
    }

    pub(crate) fn len(&self) -> usize {
        match self {
            Self::One(bytes) => bytes.len(),
            Self::Frames(frames) => frames.iter().map(Bytes::len).fold(0, usize::saturating_add),
            Self::Packed(bytes) => bytes.len(),
        }
    }

    pub(crate) fn visit(&self, mut copy: impl FnMut(&[u8])) {
        match self {
            Self::One(bytes) => copy(bytes),
            Self::Frames(frames) => {
                for frame in frames {
                    copy(frame);
                }
            }
            Self::Packed(bytes) => copy(bytes),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_batches_keep_order_when_many_small_frames_require_packing() {
        let input: Vec<_> = (0..64_u8).collect();
        let mut batch = ReadData::One(Bytes::copy_from_slice(&input[..1]));
        for (index, byte) in input.iter().enumerate().skip(1) {
            batch.push(
                Bytes::copy_from_slice(std::slice::from_ref(byte)),
                input.len(),
            );
            let mut copied = Vec::new();
            batch.visit(|frame| copied.extend_from_slice(frame));
            assert_eq!(copied, input[..=index]);
            assert_eq!(batch.len(), copied.len());
        }
        assert!(matches!(batch, ReadData::Packed(_)));
    }
}
