use std::{path::PathBuf, sync::Arc};

use phantom::{RequestBuilder, RequestTimeoutOverrides, TimeoutOverride};
use pyo3::{prelude::*, types::PyInt};
use tokio::time::Instant;

use crate::{
    error,
    header_hook::Guard as HeaderHookGuard,
    lifecycle::Admission,
    prepared_body::NativePreparedBody,
    response::NativeResponse,
    streaming_multipart::{self, NativeStreamingMultipart},
    upload::{FileBody, NativeUpload, UploadOwner},
};

pub(super) enum Body<'py> {
    Empty,
    Bytes(Vec<u8>),
    File(PathBuf),
    Producer(PyRef<'py, NativeUpload>),
    Prepared(PyRef<'py, NativePreparedBody>),
    Multipart(PyRef<'py, NativeStreamingMultipart>),
}

impl<'py> Body<'py> {
    pub(super) fn new(
        bytes: Option<Vec<u8>>,
        file: Option<PathBuf>,
        producer: Option<PyRef<'py, NativeUpload>>,
        prepared: Option<PyRef<'py, NativePreparedBody>>,
        multipart: Option<PyRef<'py, NativeStreamingMultipart>>,
        length: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let body = match (bytes, file, producer, prepared, multipart) {
            (None, None, None, None, None) => Self::Empty,
            (Some(bytes), None, None, None, None) => Self::Bytes(bytes),
            (None, Some(file), None, None, None) => Self::File(file),
            (None, None, Some(producer), None, None) => Self::Producer(producer),
            (None, None, None, Some(prepared), None) => Self::Prepared(prepared),
            (None, None, None, None, Some(multipart)) => Self::Multipart(multipart),
            _ => return Err(error::input("body_and_upload")),
        };
        if let Some(length) = length {
            let length = length
                .cast_exact::<PyInt>()
                .map_err(|_| error::input("invalid_body_length"))?
                .extract::<usize>()
                .map_err(|_| error::input("invalid_body_length"))?;
            if !matches!(&body, Self::Prepared(prepared) if prepared.inner.bytes().len() == length)
            {
                return Err(error::input("invalid_body_length"));
            }
        }
        Ok(body)
    }

    pub(super) fn is_streaming(&self) -> bool {
        matches!(self, Self::File(_) | Self::Producer(_) | Self::Multipart(_))
    }

    pub(super) fn attach(
        self,
        request: RequestBuilder,
    ) -> PyResult<(RequestBuilder, PendingUpload)> {
        Ok(match self {
            Self::Empty => (request, PendingUpload::None),
            Self::Bytes(bytes) => (request.body(bytes), PendingUpload::None),
            Self::File(path) => (request, PendingUpload::File(path)),
            Self::Prepared(body) => (
                request.prepared_body(body.inner.clone()),
                PendingUpload::None,
            ),
            Self::Producer(producer) => {
                let owner = Arc::clone(&producer.inner);
                drop(producer);
                (
                    request.streaming_body(owner.body()?),
                    PendingUpload::Stream(UploadOwner::Single(owner)),
                )
            }
            Self::Multipart(multipart) => (
                request.multipart_body(multipart.inner.take_body()?),
                PendingUpload::Stream(UploadOwner::Multipart(Arc::clone(&multipart.inner))),
            ),
        })
    }
}

pub(super) enum PendingUpload {
    None,
    File(PathBuf),
    Stream(UploadOwner),
}

pub(super) struct Dispatch {
    pub(super) request: RequestBuilder,
    pub(super) upload: PendingUpload,
    pub(super) deadline: Option<Instant>,
    pub(super) timeouts: RequestTimeoutOverrides,
    pub(super) hook_guard: Option<HeaderHookGuard>,
    pub(super) protocol: String,
}

impl Dispatch {
    pub(super) fn send<'py>(
        self,
        py: Python<'py>,
        admission: Admission,
    ) -> PyResult<Bound<'py, PyAny>> {
        let Self {
            mut request,
            upload,
            deadline,
            timeouts,
            hook_guard,
            protocol,
        } = self;
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let _hook_guard = hook_guard;
            let lifecycle = Arc::clone(admission.lifecycle());
            let send = async move {
                let upload_owner = match upload {
                    PendingUpload::None => None,
                    PendingUpload::File(path) => {
                        request =
                            request.streaming_body(FileBody::open(path).await.map_err(error::io)?);
                        None
                    }
                    PendingUpload::Stream(owner) => Some(owner),
                };
                if let Some(deadline) = deadline {
                    request = request.timeouts(timeouts.total(TimeoutOverride::Limit(
                        deadline.saturating_duration_since(Instant::now()),
                    )));
                }
                let response = request.send().await.map_err(|failure| {
                    if matches!(upload_owner, Some(UploadOwner::Multipart(_))) {
                        streaming_multipart::request_error(failure)
                    } else {
                        error::request(failure)
                    }
                })?;
                let response = NativeResponse::new(response)?;
                response.watch_upload(upload_owner, deadline)?;
                response.track(&lifecycle);
                Ok(response)
            };
            let sending = async {
                if let Some(deadline) = deadline {
                    tokio::time::timeout_at(deadline, send)
                        .await
                        .map_err(|_| error::total_timeout(Some(&protocol)))?
                } else {
                    send.await
                }
            };
            tokio::select! {
                biased;
                () = admission.aborted() => Err(error::NativeError::new_err((
                    "request", "client_closed", None::<String>, None::<String>,
                ))),
                response = sending => response,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pyo3::types::PyBool;

    #[test]
    fn body_conflict_is_reported_before_an_invalid_encoded_length() -> PyResult<()> {
        Python::initialize();
        Python::attach(|py| {
            for (file, expected) in [
                (Some(PathBuf::from("unused")), "body_and_upload"),
                (None, "invalid_body_length"),
            ] {
                let length = PyBool::new(py, true).to_owned().into_any();
                let failure = Body::new(Some(Vec::new()), file, None, None, None, Some(length))
                    .err()
                    .ok_or_else(|| error::input("expected_body_validation_error"))?;
                let (category, kind, _, _): (String, String, Option<String>, Option<String>) =
                    failure.value(py).getattr("args")?.extract()?;
                assert_eq!((category.as_str(), kind.as_str()), ("input", expected));
            }
            Ok(())
        })
    }
}
