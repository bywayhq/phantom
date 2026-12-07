use phantom::{Client, RawRequestErrorKind, RequestBuilder};
use pyo3::{
    prelude::*,
    types::{PyBytes, PyInt, PyTuple},
};

use crate::error;

pub(super) fn import(
    client: &Client,
    url: &str,
    owner: &Bound<'_, PyAny>,
) -> PyResult<RequestBuilder> {
    let pair = owner
        .cast_exact::<PyTuple>()
        .map_err(|_| error::input("invalid_raw_http1"))?;
    if pair.len() != 2 {
        return Err(error::input("invalid_raw_http1"));
    }
    let message = pair.get_item(0)?;
    let bytes = message
        .cast_exact::<PyBytes>()
        .map_err(|_| error::input("invalid_raw_http1_message"))?
        .as_bytes();
    let maximum = pair
        .get_item(1)?
        .cast_exact::<PyInt>()
        .ok()
        .and_then(|number| number.extract::<usize>().ok())
        .ok_or_else(|| error::input("invalid_raw_http1_maximum_bytes"))?;
    owner
        .py()
        .detach(|| client.request_from_http1(url, bytes, maximum))
        .map_err(|error| failure(error.kind()))
}

fn failure(kind: RawRequestErrorKind) -> PyErr {
    let kind = match kind {
        RawRequestErrorKind::InputTooLarge => "input_too_large",
        RawRequestErrorKind::HeadTooLarge => "head_too_large",
        RawRequestErrorKind::TooManyHeaders => "too_many_headers",
        RawRequestErrorKind::InvalidSyntax => "invalid_syntax",
        RawRequestErrorKind::UnsupportedVersion => "unsupported_version",
        RawRequestErrorKind::InvalidDestination => "invalid_destination",
        RawRequestErrorKind::UnsupportedTarget => "unsupported_target",
        RawRequestErrorKind::TargetMismatch => "target_mismatch",
        RawRequestErrorKind::InvalidHost => "invalid_host",
        RawRequestErrorKind::HostMismatch => "host_mismatch",
        RawRequestErrorKind::UnsupportedHeader => "unsupported_header",
        RawRequestErrorKind::InvalidContentLength => "invalid_content_length",
        RawRequestErrorKind::BodyLengthMismatch => "body_length_mismatch",
        RawRequestErrorKind::Request => "request",
        _ => "unknown",
    };
    error::NativeError::new_err(("raw_request", kind, Some("h1"), None::<String>))
}
