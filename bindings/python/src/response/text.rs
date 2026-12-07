use std::sync::{Arc, atomic::Ordering};

use phantom::{ResponseReadErrorKind, ResponseTextDecoder, ResponseTrailers};
use pyo3::{exceptions::PyMemoryError, prelude::*};

use super::{BodyOwner, BodyStream, COMPLETE, OPEN, ReadLease, Stream, check_chunk_size};
use crate::error;

pub(super) struct TextStream {
    body: BodyStream,
    decoder: ResponseTextDecoder,
    chunk_size: usize,
}

impl TextStream {
    pub(super) fn into_trailers(self) -> ResponseTrailers {
        self.body.body.into_trailers()
    }

    async fn next_chunk(&mut self, protocol: &str) -> PyResult<Option<String>> {
        while let Some(bytes) = self.body.next_bytes(self.chunk_size).await? {
            let text = self
                .decoder
                .decode(&bytes, usize::MAX, false)
                .map_err(|error| text_error(error, protocol))?;
            if !text.is_empty() {
                return Ok(Some(text));
            }
            // Stateful encodings can consume many ready bytes without emitting text.
            tokio::task::coop::consume_budget().await;
        }
        Ok(None)
    }
}

#[pyclass]
pub(crate) struct NativeTextStream {
    owner: Arc<BodyOwner>,
}

impl NativeTextStream {
    pub(super) fn from_response(owner: &Arc<BodyOwner>, chunk_size: usize) -> PyResult<Self> {
        check_chunk_size(chunk_size)?;
        let mut lease = ReadLease::acquire(owner)?;
        if owner.state.load(Ordering::SeqCst) != OPEN {
            return Err(owner.closed_error());
        }
        let decoder = match &lease.stream {
            Some(Stream::Body(BodyStream {
                head: Some(head), ..
            })) => ResponseTextDecoder::from_headers(&head.headers),
            _ => {
                lease.restore()?;
                return Err(error::input("body_consumed"));
            }
        };
        let decoder = match decoder {
            Ok(decoder) => decoder,
            Err(error) => {
                lease.restore()?;
                return Err(text_error(error, &owner.protocol));
            }
        };
        let Some(Stream::Body(mut body)) = lease.stream.take() else {
            return Err(error::input("body_state"));
        };
        body.head = None;
        lease.stream = Some(Stream::Text(TextStream {
            body,
            decoder,
            chunk_size,
        }));
        lease.restore()?;
        Ok(Self {
            owner: Arc::clone(owner),
        })
    }
}

#[pymethods]
impl NativeTextStream {
    fn next_text<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let owner = Arc::clone(&self.owner);
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let mut lease = ReadLease::acquire(&owner)?;
            let Some(Stream::Text(stream)) = lease.stream.as_mut() else {
                if owner.state.load(Ordering::SeqCst) == COMPLETE {
                    return Ok(None::<String>);
                }
                return Err(owner.closed_error());
            };
            let changed = owner.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if owner.state.load(Ordering::SeqCst) != OPEN {
                return Err(owner.closed_error());
            }
            let chunk = tokio::select! {
                biased;
                () = &mut changed => return Err(owner.closed_error()),
                result = stream.next_chunk(&owner.protocol) => result?,
            };
            if chunk.is_some() {
                lease.restore()?;
                return Ok(chunk);
            }
            let final_text = stream.decoder.decode(&[], usize::MAX, true);
            // Wire EOF retains trailers even when final charset validation fails.
            lease.complete()?;
            let text = final_text.map_err(|error| text_error(error, &owner.protocol))?;
            Ok((!text.is_empty()).then_some(text))
        })
    }
}

fn text_error(kind: ResponseReadErrorKind, protocol: &str) -> PyErr {
    let kind = match kind {
        ResponseReadErrorKind::InvalidContentType => "invalid_content_type",
        ResponseReadErrorKind::UnsupportedCharset => "unsupported_charset",
        ResponseReadErrorKind::TextLimit => {
            return PyMemoryError::new_err("could not allocate decoded response text");
        }
        _ => "text_decode",
    };
    error::NativeError::new_err(("response", kind, protocol.to_owned(), None::<String>))
}
