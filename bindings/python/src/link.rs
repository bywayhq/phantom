//! Parse borrowed Python Link field values with the public Rust parser.

use phantom::{LinkParseErrorKind, parse_link_headers};
use pyo3::{
    create_exception,
    exceptions::{PyException, PyTypeError, PyValueError},
    prelude::*,
    types::{PyBytes, PyInt},
};

create_exception!(_native, NativeLinkParseError, PyException);

type Parameter<'py> = (String, Option<Bound<'py, PyBytes>>);
type Fields<'py> = (String, Vec<Parameter<'py>>, Vec<String>, Option<String>);

fn parse_error(kind: LinkParseErrorKind, index: usize, offset: usize) -> PyErr {
    let kind = match kind {
        LinkParseErrorKind::InputTooLarge => "input_too_large",
        LinkParseErrorKind::InvalidSyntax => "invalid_syntax",
        LinkParseErrorKind::InvalidTarget => "invalid_target",
        LinkParseErrorKind::InvalidParameter => "invalid_parameter",
        LinkParseErrorKind::InvalidRelation => "invalid_relation",
        LinkParseErrorKind::InvalidAnchor => "invalid_anchor",
        _ => "unknown",
    };
    NativeLinkParseError::new_err((kind, index, offset))
}

#[pyfunction]
pub(super) fn parse_response_links<'py>(
    py: Python<'py>,
    values: &Bound<'py, PyAny>,
    max_bytes: &Bound<'py, PyAny>,
) -> PyResult<Vec<Fields<'py>>> {
    let mut remaining = max_bytes
        .cast_exact::<PyInt>()
        .map_err(|_| PyTypeError::new_err("max_bytes must be an integer"))?
        .extract::<usize>()
        .map_err(|_| PyValueError::new_err("max_bytes must fit a nonnegative native size"))?;
    let mut links = Vec::new();
    for (index, value) in values.try_iter()?.enumerate() {
        let value = value?;
        let value = value
            .cast::<PyBytes>()
            .map_err(|_| PyTypeError::new_err("Link field values must be bytes"))?
            .as_bytes();
        // The core parses each field independently and charges one comma
        // between fields. Carry that budget across one borrowed field at a time.
        remaining = remaining
            .checked_sub(usize::from(index != 0))
            .ok_or_else(|| parse_error(LinkParseErrorKind::InputTooLarge, index, 0))?;
        let parsed = py
            .detach(|| parse_link_headers([value], remaining))
            .map_err(|error| parse_error(error.kind(), index, error.byte_offset()))?;
        remaining -= value.len();
        links.extend(parsed);
    }
    Ok(links
        .into_iter()
        .map(|link| {
            (
                link.target().to_owned(),
                link.parameters()
                    .iter()
                    .map(|parameter| {
                        (
                            parameter.name().to_owned(),
                            parameter.value().map(|value| PyBytes::new(py, value)),
                        )
                    })
                    .collect(),
                link.relations().to_vec(),
                link.anchor().map(str::to_owned),
            )
        })
        .collect())
}
