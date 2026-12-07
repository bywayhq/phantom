//! Validate and own one producer-supplied terminal trailer frame.

use crate::error;
use http::{HeaderMap, HeaderName, HeaderValue};
use phantom::RequestTrailerName;
use pyo3::{
    prelude::*,
    types::{PyBool, PyBytes, PyList, PyString, PyTuple},
};

const MAX_FIELDS: usize = 100;
const MAX_BYTES: usize = 32 * 1024;

pub(super) fn declaration(value: Option<&Bound<'_, PyAny>>) -> PyResult<Vec<RequestTrailerName>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let invalid = || error::input("invalid_upload_trailer_names");
    let names = value.cast_exact::<PyTuple>().map_err(|_| invalid())?;
    if names.len() > MAX_FIELDS {
        return Err(error::input("upload_trailers_limit"));
    }
    let mut remaining = MAX_BYTES;
    names
        .iter()
        .map(|item| {
            let item = item.cast_exact::<PyString>().map_err(|_| invalid())?;
            if item.len()? > remaining {
                return Err(error::input("upload_trailers_limit"));
            }
            let name = item.to_str().map_err(|_| invalid())?;
            remaining = remaining
                .checked_sub(name.len())
                .ok_or_else(|| error::input("upload_trailers_limit"))?;
            HeaderName::from_bytes(name.as_bytes()).map_err(|_| invalid())?;
            Ok(RequestTrailerName::new(name))
        })
        .collect()
}

pub(super) fn terminal(
    fields: &Bound<'_, PyList>,
    names: &[RequestTrailerName],
) -> PyResult<HeaderMap> {
    if names.is_empty() || fields.len() != names.len() {
        return Err(error::input("upload_trailers_mismatch"));
    }
    let invalid = || error::input("invalid_upload_trailer");
    let mut remaining = MAX_BYTES;
    let mut borrowed = Vec::with_capacity(fields.len());
    for field in fields.iter() {
        let (name, value, sensitive): (Bound<'_, PyString>, Bound<'_, PyBytes>, Bound<'_, PyBool>) =
            field.extract().map_err(|_| invalid())?;
        if name.len()? > remaining || value.as_bytes().len() > remaining {
            return Err(error::input("upload_trailers_limit"));
        }
        let name = name.to_str().map_err(|_| invalid())?;
        remaining = remaining
            .checked_sub(name.len())
            .and_then(|remaining| remaining.checked_sub(value.as_bytes().len()))
            .ok_or_else(|| error::input("upload_trailers_limit"))?;
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| invalid())?;
        borrowed.push((name, value, sensitive));
    }
    let mut trailers = HeaderMap::with_capacity(fields.len());
    for (name, value, sensitive) in borrowed {
        let mut value = HeaderValue::from_bytes(value.as_bytes()).map_err(|_| invalid())?;
        value.set_sensitive(sensitive.is_true());
        trailers.append(name, value);
    }
    Ok(trailers)
}
